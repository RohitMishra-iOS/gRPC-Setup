//! App registry — Firebase's "Add app" on the Project overview.
//!
//! A project (the DM app id that DMOptions.appId and DM_API_KEYS use, e.g. "dmart-ready") holds
//! registered apps, one per platform build: an Apple app (bundle ID), an Android app (package name),
//! or a web app (nickname). Unity and Flutter register Apple / Android / web apps too, marked with
//! their framework. Each registered app gets an id and a config file for its SDK:
//!
//!     Apple    DMService-Info.plist   (DMOptions.defaultOptions() reads it; Firebase key names where
//!                                     they mean the same: API_KEY, PROJECT_ID, BUNDLE_ID, …)
//!     Android  dm-services.json       (DMOptions.fromAssets(context) reads it, from app/src/main/assets)
//!     Web      a JS config object
//!     Flutter  lib/dm_options.dart    (one file for the Flutter app's iOS / Android / web apps)
//!
//! Routes (admin key):
//!     GET    /admin/projects/:project/apps                    registered apps
//!     POST   /admin/projects/:project/apps                    register; body depends on platform
//!     PATCH  /admin/projects/:project/apps/:id                nickname / App Store ID / SHA-1s
//!     DELETE /admin/projects/:project/apps/:id
//!     GET    /admin/projects/:project/apps/:id/config         {filename, mime, content}
//!     GET    /admin/projects/:project/flutter-config?ids=a,b  {filename: "dm_options.dart", …}
//!
//! The config files carry the project's API key (its DM_API_KEYS entry) and the server URL:
//! DM_PUBLIC_URL when set, otherwise the scheme + host the request came in on.
//!
//! Registration is enforced (3.7): an iOS / Android SDK request (dm.sdk.v1: analytics, crashes,
//! performance, Remote Config, messaging) whose context.bundle_id isn't registered for its platform
//! in the project is refused with PERMISSION_DENIED "APP_NOT_REGISTERED: …" (HTTP 403 on gRPC-Web /
//! JSON). The SDKs keep queued data and retry, so it arrives once the app is registered. Refused
//! apps are listed under GET …/unregistered-apps (the console offers "Register" and "Decline";
//! DELETE …/unregistered-apps/:platform/:bundle_id declines one: it stays refused and drops off the
//! list for good, even as it keeps retrying, until someone registers it). Apple platforms
//! (ios, macos, tvos, watchos) check the Apple registrations; web, JVM and server clients aren't
//! checked. Switch it per project with PUT …/registration {"require_registered_apps": false}, or
//! for every project with DM_REQUIRE_REGISTERED_APPS=false (the per-project setting wins).

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, patch};
use axum::{Json as AxumJson, Router};
use futures_util::TryStreamExt;
use mongodb::bson::{doc, Bson, DateTime, Document};
use serde::Deserialize;
use serde_json::{json, Value as Json};

use super::admin::{db_error, error, ok, to_json, ApiResult};
use super::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects/:project/apps", get(list).post(register))
        .route("/projects/:project/apps/:id", patch(update).delete(remove))
        .route("/projects/:project/apps/:id/config", get(config_file))
        .route("/projects/:project/flutter-config", get(flutter_config))
        .route("/projects/:project/registration", get(get_registration).put(put_registration))
        .route("/projects/:project/unregistered-apps", get(unregistered_apps))
        .route("/projects/:project/unregistered-apps/:platform/:bundle_id", delete(decline_unregistered))
}

const PLATFORMS: [&str; 3] = ["ios", "android", "web"];
/// SDK services a config file can switch on / off (Firebase's IS_*_ENABLED flags).
pub const SERVICES: [&str; 5] = ["analytics", "crashlytics", "performance", "remote_config", "messaging"];

fn default_services() -> Document {
    SERVICES.iter().map(|s| (s.to_string(), Bson::Boolean(true))).collect()
}

/// The app's services, all on unless switched off (apps registered before 3.6 have none stored).
fn services_of(app: &Document) -> Vec<(&'static str, bool)> {
    let stored = app.get_document("services").ok();
    SERVICES.iter().map(|s| (*s, stored.and_then(|d| d.get_bool(s).ok()).unwrap_or(true))).collect()
}
const FRAMEWORKS: [&str; 3] = ["native", "unity", "flutter"];

#[derive(Deserialize)]
struct RegisterRequest {
    platform: String,
    #[serde(default)]
    framework: Option<String>,
    #[serde(default)]
    nickname: Option<String>,
    /// Apple bundle ID (ios).
    #[serde(default)]
    bundle_id: Option<String>,
    /// App Store ID, digits only (ios, optional).
    #[serde(default)]
    app_store_id: Option<String>,
    /// Android package name (android).
    #[serde(default)]
    package_name: Option<String>,
    /// Debug signing certificate SHA-1 (android, optional).
    #[serde(default)]
    sha1: Option<String>,
    /// "Also set up Hosting" (web) — recorded only; DM has no hosting product.
    #[serde(default)]
    hosting: bool,
    #[serde(default)]
    by: Option<String>,
}

fn trimmed(v: &Option<String>) -> String {
    v.as_deref().unwrap_or("").trim().to_string()
}

/// Apple: letters, digits, hyphens and periods (Apple's rule for bundle IDs).
pub fn valid_bundle_id(v: &str) -> bool {
    !v.is_empty() && v.len() <= 155 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') && !v.starts_with('.') && !v.ends_with('.')
}

/// Android: at least two segments, each starting with a letter, then letters / digits / _.
pub fn valid_package_name(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() >= 2
        && v.len() <= 255
        && parts.iter().all(|p| {
            let mut chars = p.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// 40 hex digits, with or without colons → "AA:BB:…" upper case.
pub fn normalize_sha1(v: &str) -> Option<String> {
    let hex: String = v.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
    if hex.len() != 40 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let upper = hex.to_uppercase();
    Some(upper.as_bytes().chunks(2).map(|p| std::str::from_utf8(p).unwrap()).collect::<Vec<_>>().join(":"))
}

fn new_app_id(platform: &str) -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    format!("1:{platform}:{}", &hex[..16])
}

async fn list(State(state): State<AppState>, Path(project): Path<String>) -> ApiResult {
    let mut cursor = state.db.registered_apps.find(doc! { "project": &project }).sort(doc! { "created_at": 1 }).await.map_err(db_error)?;
    let mut apps = Vec::new();
    while let Some(row) = cursor.try_next().await.map_err(db_error)? {
        apps.push(public(row));
    }
    ok(json!({ "project": project, "apps": apps }))
}

/// Row → API shape (`id` instead of `_id`).
fn public(mut row: Document) -> Json {
    if let Some(id) = row.remove("_id") {
        row.insert("id", id);
    }
    let services: Document = services_of(&row).into_iter().map(|(k, v)| (k.to_string(), Bson::Boolean(v))).collect();
    row.insert("services", services);
    // Dates as plain ISO 8601 strings, not {"$date": …}.
    for key in ["created_at", "updated_at"] {
        if let Ok(date) = row.get_datetime(key) {
            let text = date.try_to_rfc3339_string().unwrap_or_default();
            row.insert(key, text);
        }
    }
    to_json(row)
}

async fn register(State(state): State<AppState>, Path(project): Path<String>, AxumJson(body): AxumJson<RegisterRequest>) -> ApiResult {
    let platform = body.platform.trim().to_lowercase();
    if !PLATFORMS.contains(&platform.as_str()) {
        return Err(error(StatusCode::BAD_REQUEST, "platform must be ios, android or web"));
    }
    let framework = body.framework.as_deref().unwrap_or("native").trim().to_lowercase();
    if !FRAMEWORKS.contains(&framework.as_str()) || (framework == "unity" && platform == "web") {
        return Err(error(StatusCode::BAD_REQUEST, "framework must be native, unity (ios / android) or flutter"));
    }
    let nickname = trimmed(&body.nickname);
    if nickname.chars().count() > 100 {
        return Err(error(StatusCode::BAD_REQUEST, "App nickname must be at most 100 characters"));
    }
    let now = DateTime::now();
    let mut row = doc! {
        "_id": new_app_id(&platform), "project": &project, "platform": &platform, "framework": &framework,
        "nickname": &nickname, "created_at": now, "updated_at": now, "created_by": trimmed(&body.by),
        "services": default_services(),
    };
    match platform.as_str() {
        "ios" => {
            let bundle_id = trimmed(&body.bundle_id);
            if !valid_bundle_id(&bundle_id) {
                return Err(error(StatusCode::BAD_REQUEST, "Enter a valid Apple bundle ID (letters, digits, hyphens and periods, e.g. in.dmart)"));
            }
            let store = trimmed(&body.app_store_id);
            if !store.is_empty() && (!store.chars().all(|c| c.is_ascii_digit()) || store.len() > 12) {
                return Err(error(StatusCode::BAD_REQUEST, "App Store ID is the number in your App Store URL (digits only, e.g. 1234567890)"));
            }
            row.insert("bundle_id", bundle_id);
            row.insert("app_store_id", store);
        }
        "android" => {
            let package = trimmed(&body.package_name);
            if !valid_package_name(&package) {
                return Err(error(StatusCode::BAD_REQUEST, "Enter a valid Android package name (e.g. in.dmart). It is the applicationId in your app's build.gradle"));
            }
            let mut hashes = Vec::new();
            let sha1 = trimmed(&body.sha1);
            if !sha1.is_empty() {
                hashes.push(normalize_sha1(&sha1).ok_or_else(|| error(StatusCode::BAD_REQUEST, "SHA-1 must be 40 hexadecimal characters (colons optional)"))?);
            }
            // Same identifier field the SDKs report (context.bundle_id), so conditions match it.
            row.insert("bundle_id", &package);
            row.insert("package_name", package);
            row.insert("sha1", hashes);
        }
        _ => {
            if nickname.is_empty() {
                return Err(error(StatusCode::BAD_REQUEST, "App nickname is required for a web app"));
            }
            row.insert("hosting", body.hosting);
        }
    }
    // One registration per platform + bundle ID / package name in a project.
    if platform != "web" {
        let id = row.get_str("bundle_id").unwrap_or_default().to_string();
        if state.db.registered_apps.find_one(doc! { "project": &project, "platform": &platform, "bundle_id": &id }).await.map_err(db_error)?.is_some() {
            let what = if platform == "ios" { "bundle ID" } else { "package name" };
            return Err(error(StatusCode::CONFLICT, &format!("An app with {what} {id} is already registered in this project")));
        }
    }
    state.db.registered_apps.insert_one(&row).await.map_err(db_error)?;
    forget(&project);
    if platform != "web" {
        let _ = state.db.unregistered_apps.delete_many(doc! { "project": &project, "platform": &platform, "bundle_id": row.get_str("bundle_id").unwrap_or_default() }).await;
    }
    ok(json!({ "app": public(row) }))
}

#[derive(Deserialize)]
struct UpdateRequest {
    #[serde(default)]
    nickname: Option<String>,
    #[serde(default)]
    app_store_id: Option<String>,
    /// Replaces the list of SHA-1 certificate fingerprints (android).
    #[serde(default)]
    sha1: Option<Vec<String>>,
    /// Turns SDK services on / off in this app's config file, e.g. {"messaging": false}.
    #[serde(default)]
    services: Option<std::collections::HashMap<String, bool>>,
}

async fn update(State(state): State<AppState>, Path((project, id)): Path<(String, String)>, AxumJson(body): AxumJson<UpdateRequest>) -> ApiResult {
    let filter = doc! { "_id": &id, "project": &project };
    let Some(existing) = state.db.registered_apps.find_one(filter.clone()).await.map_err(db_error)? else {
        return Err(error(StatusCode::NOT_FOUND, "app not found"));
    };
    let platform = existing.get_str("platform").unwrap_or_default();
    let mut set = doc! { "updated_at": DateTime::now() };
    if let Some(services) = &body.services {
        for (name, on) in services {
            if !SERVICES.contains(&name.as_str()) {
                return Err(error(StatusCode::BAD_REQUEST, &format!("unknown service '{name}' (use {})", SERVICES.join(", "))));
            }
            set.insert(format!("services.{name}"), *on);
        }
    }
    if let Some(nickname) = body.nickname.as_deref().map(str::trim) {
        if nickname.is_empty() && platform == "web" {
            return Err(error(StatusCode::BAD_REQUEST, "App nickname is required for a web app"));
        }
        set.insert("nickname", nickname);
    }
    if let Some(store) = body.app_store_id.as_deref().map(str::trim) {
        if platform != "ios" || (!store.is_empty() && !store.chars().all(|c| c.is_ascii_digit())) {
            return Err(error(StatusCode::BAD_REQUEST, "App Store ID applies to Apple apps and is digits only"));
        }
        set.insert("app_store_id", store);
    }
    if let Some(list) = body.sha1 {
        if platform != "android" {
            return Err(error(StatusCode::BAD_REQUEST, "SHA certificate fingerprints apply to Android apps"));
        }
        let mut hashes: Vec<String> = Vec::new();
        for h in list.iter().map(|h| h.trim()).filter(|h| !h.is_empty()) {
            let n = normalize_sha1(h).ok_or_else(|| error(StatusCode::BAD_REQUEST, &format!("'{h}' is not a SHA-1 (40 hexadecimal characters)")))?;
            if !hashes.contains(&n) {
                hashes.push(n);
            }
        }
        set.insert("sha1", hashes);
    }
    state.db.registered_apps.update_one(filter.clone(), doc! { "$set": set }).await.map_err(db_error)?;
    let row = state.db.registered_apps.find_one(filter).await.map_err(db_error)?.unwrap_or(existing);
    ok(json!({ "app": public(row) }))
}

async fn remove(State(state): State<AppState>, Path((project, id)): Path<(String, String)>) -> ApiResult {
    let result = state.db.registered_apps.delete_one(doc! { "_id": &id, "project": &project }).await.map_err(db_error)?;
    if result.deleted_count == 0 {
        return Err(error(StatusCode::NOT_FOUND, "app not found"));
    }
    forget(&project);
    ok(json!({ "deleted": id }))
}

// ── Enforcement ──────────────────────────────────────────────────────────────

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
// (OnceLock: the lookup cache below.)
use std::time::{Duration, Instant};

/// Lookups cached for a minute (register / delete clear a project's entries at once).
const CACHE_TTL: Duration = Duration::from_secs(60);

fn cache() -> &'static Mutex<HashMap<String, (bool, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (bool, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached(key: &str) -> Option<bool> {
    let map = cache().lock().unwrap();
    map.get(key).filter(|(_, at)| at.elapsed() < CACHE_TTL).map(|(v, _)| *v)
}

fn remember(key: String, value: bool) {
    let mut map = cache().lock().unwrap();
    if map.len() > 10_000 {
        map.retain(|_, (_, at)| at.elapsed() < CACHE_TTL);
    }
    map.insert(key, (value, Instant::now()));
}

fn forget(project: &str) {
    let prefix = format!("{project}|");
    cache().lock().unwrap().retain(|k, _| !k.starts_with(&prefix));
}


async fn project_setting(state: &AppState, project: &str) -> Result<Option<bool>, mongodb::error::Error> {
    Ok(state.db.project_settings.find_one(doc! { "_id": project }).await?.and_then(|d| d.get_bool("require_registered_apps").ok()))
}

/// The registry platform a client platform is checked against (None = not checked).
fn registry_platform(platform: &str) -> Option<&'static str> {
    match platform.trim().to_lowercase().as_str() {
        "ios" | "macos" | "tvos" | "watchos" => Some("ios"),
        "android" => Some("android"),
        _ => None,
    }
}

/// Refuses dm.sdk.v1 calls from iOS / Android apps that aren't registered in the project.
pub async fn check_registered(state: &AppState, context: &crate::pb_dm::ClientContext) -> Result<(), tonic::Status> {
    let Some(platform) = registry_platform(&context.platform) else { return Ok(()) };
    let project = context.app_id.as_str();
    let mode_key = format!("{project}|mode");
    let required = match cached(&mode_key) {
        Some(v) => v,
        None => match project_setting(state, project).await {
            Ok(setting) => {
                let v = setting.unwrap_or(state.config.require_registered_apps);
                remember(mode_key, v);
                v
            }
            // Database unreachable: don't add an outage of our own; the call fails on storage anyway.
            Err(e) => {
                eprintln!("[Apps] registration check skipped (database: {e})");
                return Ok(());
            }
        },
    };
    if !required {
        return Ok(());
    }
    let what = if platform == "ios" { "Apple" } else { "Android" };
    let bundle = context.bundle_id.trim();
    if bundle.is_empty() {
        return Err(tonic::Status::permission_denied(format!(
            "APP_NOT_REGISTERED: this {what} client didn't send its bundle ID / package name (context.bundle_id), so project '{project}' can't check its registration. Update the DM SDK."
        )));
    }
    let key = format!("{project}|{platform}|{bundle}");
    let registered = match cached(&key) {
        Some(v) => v,
        None => {
            let found = match state.db.registered_apps.find_one(doc! { "project": project, "platform": platform, "bundle_id": bundle }).await {
                Ok(row) => row.is_some(),
                Err(e) => {
                    eprintln!("[Apps] registration check skipped (database: {e})");
                    return Ok(());
                }
            };
            remember(key, found);
            if !found {
                // Remember who tried (once a minute per app, thanks to the cache) for the console.
                let now = DateTime::now();
                let _ = state
                    .db
                    .unregistered_apps
                    .update_one(
                        doc! { "project": project, "platform": platform, "bundle_id": bundle },
                        doc! {
                            "$set": { "last_seen": now, "sdk_version": &context.sdk_version, "app_version": &context.app_version },
                            "$setOnInsert": { "first_seen": now },
                            "$inc": { "attempts": 1 },
                        },
                    )
                    .upsert(true)
                    .await;
            }
            found
        }
    };
    if registered {
        return Ok(());
    }
    let id = if platform == "ios" { "bundle ID" } else { "package name" };
    Err(tonic::Status::permission_denied(format!(
        "APP_NOT_REGISTERED: the {what} app with {id} '{bundle}' isn't registered in project '{project}'. Register it in DM Console → Project overview → Add app, then use its {}.",
        if platform == "ios" { "DMService-Info.plist" } else { "dm-services.json" }
    )))
}

async fn get_registration(State(state): State<AppState>, Path(project): Path<String>) -> ApiResult {
    let setting = project_setting(&state, &project).await.map_err(db_error)?;
    let default = state.config.require_registered_apps;
    ok(json!({ "project": project, "require_registered_apps": setting, "default": default, "effective": setting.unwrap_or(default) }))
}

#[derive(Deserialize)]
struct RegistrationRequest {
    /// true / false, or null to follow DM_REQUIRE_REGISTERED_APPS.
    require_registered_apps: Option<bool>,
}

async fn put_registration(State(state): State<AppState>, Path(project): Path<String>, AxumJson(body): AxumJson<RegistrationRequest>) -> ApiResult {
    let update = match body.require_registered_apps {
        Some(v) => doc! { "$set": { "require_registered_apps": v, "updated_at": DateTime::now() } },
        None => doc! { "$unset": { "require_registered_apps": "" } },
    };
    state.db.project_settings.update_one(doc! { "_id": &project }, update).upsert(true).await.map_err(db_error)?;
    forget(&project);
    get_registration(State(state), Path(project)).await
}

async fn unregistered_apps(State(state): State<AppState>, Path(project): Path<String>) -> ApiResult {
    let mut cursor = state.db.unregistered_apps.find(doc! { "project": &project, "declined": { "$ne": true } }).sort(doc! { "last_seen": -1 }).limit(50).await.map_err(db_error)?;
    let mut apps = Vec::new();
    while let Some(mut row) = cursor.try_next().await.map_err(db_error)? {
        row.remove("_id");
        for key in ["first_seen", "last_seen"] {
            if let Ok(date) = row.get_datetime(key) {
                let text = date.try_to_rfc3339_string().unwrap_or_default();
                row.insert(key, text);
            }
        }
        apps.push(to_json(row));
    }
    ok(json!({ "project": project, "apps": apps }))
}

/// Declines a refused app: it stays refused (nothing changes for the SDK) and leaves the
/// unregistered list. The row is kept, flagged, so the app's retries don't bring it back.
/// Registering the app later deletes the row as usual.
async fn decline_unregistered(State(state): State<AppState>, Path((project, platform, bundle_id)): Path<(String, String, String)>) -> ApiResult {
    let result = state
        .db
        .unregistered_apps
        .update_one(
            doc! { "project": &project, "platform": &platform, "bundle_id": &bundle_id },
            doc! { "$set": { "declined": true, "declined_at": DateTime::now() } },
        )
        .await
        .map_err(db_error)?;
    if result.matched_count == 0 {
        return Err(error(StatusCode::NOT_FOUND, &format!("No unregistered {platform} app {bundle_id} in project {project}")));
    }
    ok(json!({ "declined": { "project": project, "platform": platform, "bundle_id": bundle_id } }))
}

// ── Config files ─────────────────────────────────────────────────────────────

struct Common {
    project: String,
    api_key: String,
    server_url: String,
}

fn common(state: &AppState, project: &str, headers: &HeaderMap) -> Common {
    let api_key = state
        .config
        .api_keys
        .iter()
        .find(|(app, _)| app.as_deref() == Some(project))
        .or_else(|| state.config.api_keys.iter().find(|(app, _)| app.is_none()))
        .map(|(_, key)| key.clone())
        .unwrap_or_default();
    let server_url = std::env::var("DM_PUBLIC_URL").ok().map(|u| u.trim().trim_end_matches('/').to_string()).filter(|u| !u.is_empty()).unwrap_or_else(|| {
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(|v| v.split(',').next().unwrap_or("").trim().to_string());
        let host = header("x-forwarded-host").or_else(|| header("host")).unwrap_or_else(|| "localhost".into());
        let local = host.starts_with("localhost") || host.starts_with("127.") || host.starts_with("0.0.0.0");
        let scheme = header("x-forwarded-proto").unwrap_or_else(|| if local { "http".into() } else { "https".into() });
        format!("{scheme}://{host}")
    });
    Common { project: project.to_string(), api_key, server_url }
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// DMService-Info.plist — the DM version of GoogleService-Info.plist. Keys that mean the same
/// thing keep Firebase's names (API_KEY, PROJECT_ID, BUNDLE_ID, STORAGE_BUCKET, PLIST_VERSION,
/// IS_*_ENABLED); DM_APP_ID is GOOGLE_APP_ID's counterpart and SERVER_URL is the DM server.
fn plist(c: &Common, app: &Document) -> String {
    let s = |k: &str| app.get_str(k).unwrap_or_default().to_string();
    let entry = |k: &str, v: &str| format!("\t<key>{k}</key>\n\t<string>{}</string>\n", xml(v));
    let flag = |k: &str, on: bool| format!("\t<key>{k}</key>\n\t<{}/>\n", if on { "true" } else { "false" });
    let mut body = String::new();
    body += &entry("API_KEY", &c.api_key);
    body += &entry("PLIST_VERSION", "1");
    body += &entry("BUNDLE_ID", &s("bundle_id"));
    body += &entry("PROJECT_ID", &c.project);
    body += &entry("STORAGE_BUCKET", "default");
    for (service, on) in services_of(app) {
        body += &flag(&format!("IS_{}_ENABLED", service.to_uppercase()), on);
    }
    body += &entry("DM_APP_ID", &s("_id"));
    body += &entry("SERVER_URL", &c.server_url);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n{body}</dict>\n</plist>\n"
    )
}

fn services_object(app: &Document) -> Json {
    Json::Object(services_of(app).into_iter().map(|(k, on)| (format!("{k}_service"), json!({ "enabled": on }))).collect())
}

/// dm-services.json — laid out like google-services.json (project_info + client[]).
fn services_json(c: &Common, app: &Document) -> String {
    let sha1: Vec<String> = app.get_array("sha1").map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let value = json!({
        "project_info": { "project_id": c.project, "server_url": c.server_url, "storage_bucket": "default" },
        "client": [{
            "client_info": {
                "dm_app_id": app.get_str("_id").unwrap_or_default(),
                "android_client_info": { "package_name": app.get_str("package_name").unwrap_or_default() },
            },
            "api_key": [{ "current_key": c.api_key }],
            "certificate_hash": sha1,
            "services": services_object(app),
        }],
        "configuration_version": "1",
    });
    serde_json::to_string_pretty(&value).unwrap() + "\n"
}

/// The web config object — like firebaseConfig (apiKey, projectId, storageBucket, appId).
fn web_config(c: &Common, app: &Document) -> String {
    format!(
        "// DM web app \"{}\"\nconst dmConfig = {{\n  apiKey: {},\n  projectId: {},\n  storageBucket: \"default\",\n  appId: {},\n  serverUrl: {},\n}};\n",
        app.get_str("nickname").unwrap_or_default(),
        json!(c.api_key),
        json!(c.project),
        json!(app.get_str("_id").unwrap_or_default()),
        json!(c.server_url),
    )
}

async fn config_file(State(state): State<AppState>, Path((project, id)): Path<(String, String)>, headers: HeaderMap) -> ApiResult {
    let Some(app) = state.db.registered_apps.find_one(doc! { "_id": &id, "project": &project }).await.map_err(db_error)? else {
        return Err(error(StatusCode::NOT_FOUND, "app not found"));
    };
    let c = common(&state, &project, &headers);
    let (filename, mime, content) = match app.get_str("platform").unwrap_or_default() {
        "ios" => ("DMService-Info.plist", "application/x-plist", plist(&c, &app)),
        "android" => ("dm-services.json", "application/json", services_json(&c, &app)),
        _ => ("dm-config.js", "text/javascript", web_config(&c, &app)),
    };
    ok(json!({ "filename": filename, "mime": mime, "content": content, "api_key_missing": c.api_key.is_empty(), "server_url": c.server_url }))
}

#[derive(Deserialize)]
struct FlutterQuery {
    ids: String,
}

/// lib/dm_options.dart for a Flutter app's registered iOS / Android / web apps (like
/// firebase_options.dart from `flutterfire configure`).
async fn flutter_config(State(state): State<AppState>, Path(project): Path<String>, Query(query): Query<FlutterQuery>, headers: HeaderMap) -> ApiResult {
    let ids: Vec<Bson> = query.ids.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| Bson::String(s.into())).collect();
    let mut cursor = state.db.registered_apps.find(doc! { "project": &project, "_id": { "$in": ids } }).await.map_err(db_error)?;
    let mut apps = Vec::new();
    while let Some(row) = cursor.try_next().await.map_err(db_error)? {
        apps.push(row);
    }
    if apps.is_empty() {
        return Err(error(StatusCode::NOT_FOUND, "no registered apps with those ids"));
    }
    let c = common(&state, &project, &headers);
    let q = |s: &str| json!(s).to_string().replace('$', "\\$");
    let mut getters = String::new();
    let mut cases = String::new();
    let mut has_web = false;
    for app in &apps {
        let platform = app.get_str("platform").unwrap_or_default();
        let (name, case, extra) = match platform {
            "ios" => ("ios", "      case TargetPlatform.iOS:\n        return ios;\n", format!("    iosBundleId: {},\n", q(app.get_str("bundle_id").unwrap_or_default()))),
            "android" => ("android", "      case TargetPlatform.android:\n        return android;\n", format!("    androidPackageName: {},\n", q(app.get_str("package_name").unwrap_or_default()))),
            _ => {
                has_web = true;
                ("web", "", String::new())
            }
        };
        if getters.contains(&format!("DMOptions {name} ")) {
            continue;
        }
        cases += case;
        getters += &format!(
            "\n  static const DMOptions {name} = DMOptions(\n    apiKey: {},\n    appId: {},\n    projectId: {},\n    storageBucket: 'default',\n    serverUrl: {},\n{extra}  );\n",
            q(&c.api_key), q(app.get_str("_id").unwrap_or_default()), q(&c.project), q(&c.server_url),
        );
    }
    let web_branch = if has_web { "    if (kIsWeb) return web;\n" } else { "    if (kIsWeb) {\n      throw UnsupportedError('No web app is registered for this Flutter app.');\n    }\n" };
    let content = format!(
        "// Generated by DM Console for project \"{project}\". Do not edit by hand: register more apps\n// in the console and download this file again.\n\nimport 'package:flutter/foundation.dart' show defaultTargetPlatform, kIsWeb, TargetPlatform;\n\n/// Like FirebaseOptions: apiKey, appId (this platform's app), projectId, storageBucket, plus the DM serverUrl.\nclass DMOptions {{\n  const DMOptions({{required this.apiKey, required this.appId, required this.projectId, required this.storageBucket, required this.serverUrl, this.iosBundleId, this.androidPackageName}});\n  final String apiKey;\n  final String appId;\n  final String projectId;\n  final String storageBucket;\n  final String serverUrl;\n  final String? iosBundleId;\n  final String? androidPackageName;\n}}\n\nclass DefaultDMOptions {{\n  static DMOptions get currentPlatform {{\n{web_branch}    switch (defaultTargetPlatform) {{\n{cases}      default:\n        throw UnsupportedError('DefaultDMOptions are not configured for $defaultTargetPlatform.');\n    }}\n  }}\n{getters}}}\n"
    );
    ok(json!({ "filename": "dm_options.dart", "mime": "text/x-dart", "content": content, "api_key_missing": c.api_key.is_empty(), "server_url": c.server_url }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        assert!(valid_bundle_id("in.dmart"));
        assert!(valid_bundle_id("in.dmart.stg-1"));
        assert!(!valid_bundle_id("in dmart"));
        assert!(!valid_bundle_id("in_dmart"));
        assert!(valid_package_name("in.dmart"));
        assert!(valid_package_name("com.example.my_app2"));
        assert!(!valid_package_name("dmart"));
        assert!(!valid_package_name("in.1dmart"));
        assert!(!valid_package_name("in.dm-art"));
        assert_eq!(normalize_sha1("aa bb").as_deref(), None);
        assert_eq!(
            normalize_sha1("da39a3ee5e6b4b0d3255bfef95601890afd80709").as_deref(),
            Some("DA:39:A3:EE:5E:6B:4B:0D:32:55:BF:EF:95:60:18:90:AF:D8:07:09")
        );
    }
}
