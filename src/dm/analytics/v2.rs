//! Event schema v2 (dm-specs TBL-020): how events rows are stored.
//!
//! * `event_params`, `user_properties` and `items[].item_params` are a list with ONE entry that
//!   holds a fixed set of keys, like `items` — `[{ga_session_id: "…", DM_screen: "Home", currency:
//!   null, …}]` — instead of GA4's `[{key, value: {string_value, int_value, …}}]`.
//! * Every scalar value in the row is text (`event_timestamp`, `price`, `quantity`, true/false,
//!   dates…). `null`, objects and lists keep their shape; `_id` is unchanged.
//!
//! The fixed keys are kept per app dataset in `analytics_param_keys` (`_id = analytics_<app>`). A
//! key the server hasn't seen before is appended to the list the first time an event carries it.
//! Rows are built in the GA4 layout (row.rs) and converted here just before they are written, so
//! validation, currency conversion and revenue maths still work on real numbers.
//!
//! Stored rows from before v2 are converted once at start-up (`spawn_once`), after a backup copy of
//! each table is written to `<database>_backup_v1`; `POST /admin/analytics/migrate-event-schema-v2`
//! runs it on demand. Readers use the helpers at the bottom, which accept both layouts.

use std::collections::HashMap;
use std::sync::Mutex;

use axum::extract::State;
use axum::response::Response;
use futures_util::{StreamExt, TryStreamExt};
use mongodb::bson::{doc, Bson, DateTime, Document};
use serde_json::json;

use super::tables::{parse_table, Kind};
use crate::db::Db;
use crate::dm::admin::{db_error, ok};
use crate::dm::AppState;
use crate::BoxError;

pub const KEYS_COLLECTION: &str = "analytics_param_keys";
const MARKER: &str = "event_schema_v2";
const MIGRATIONS: &str = "dm_migrations";

/// Keys every app's event_params start with (SDK automatic parameters), in this order.
pub const BASE_EVENT_KEYS: [&str; 9] =
    ["ga_session_id", "ga_session_number", "engaged_session_event", "DM_event_origin", "DM_screen", "DM_screen_class", "DM_screen_id", "currency", "value"];
/// Automatic keys that come first when they occur in an app's data.
const AUTOMATIC_EVENT_KEYS: [&str; 44] = [
    "ga_session_id", "ga_session_number", "engaged_session_event", "engagement_time_msec", "session_engaged",
    "DM_event_origin", "DM_screen", "DM_screen_class", "DM_screen_id",
    "DM_previous_screen", "DM_previous_class", "DM_previous_id", "DM_previous_app_version", "DM_previous_os_version",
    "first_open_time", "previous_first_open_count", "update_with_analytics", "system_app", "system_app_update",
    "detected_by", "previous_installation_id", "device_install_key",
    "currency", "value", "transaction_id", "tax", "shipping", "coupon", "payment_type", "shipping_tier",
    "item_list_id", "item_list_name", "promotion_id", "promotion_name", "creative_name", "creative_slot",
    "search_term", "method", "content_type", "item_id", "level", "score", "success", "virtual_currency_name",
];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Keys {
    pub event_params: Vec<String>,
    pub user_properties: Vec<String>,
    pub item_params: Vec<String>,
}

impl Keys {
    fn base() -> Self {
        Keys { event_params: BASE_EVENT_KEYS.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }
    fn from_document(d: &Document) -> Self {
        let list = |k: &str| d.get_array(k).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
        Keys { event_params: list("event_params"), user_properties: list("user_properties"), item_params: list("item_params") }
    }
}

// ── Values → text ────────────────────────────────────────────────────────────────────────────────

/// Decimals keep 15 significant digits, so 14.850000000000001 (floating-point noise) is "14.85".
pub fn number_text(v: f64) -> Option<String> {
    if !v.is_finite() {
        return None;
    }
    if v.fract() == 0.0 && v.abs() < 1e15 {
        return Some(format!("{}", v as i64));
    }
    let rounded: f64 = format!("{v:.14e}").parse().unwrap_or(v);
    Some(format!("{rounded}"))
}

/// A scalar as text; None for null, documents and arrays.
pub fn scalar_text(b: &Bson) -> Option<String> {
    match b {
        Bson::String(s) => Some(s.clone()),
        Bson::Boolean(v) => Some(if *v { "true" } else { "false" }.to_string()),
        Bson::Int32(n) => Some(n.to_string()),
        Bson::Int64(n) => Some(n.to_string()),
        Bson::Double(n) => number_text(*n),
        Bson::Decimal128(d) => Some(d.to_string()),
        Bson::DateTime(d) => d.try_to_rfc3339_string().ok(),
        Bson::ObjectId(o) => Some(o.to_hex()),
        Bson::Timestamp(t) => Some(format!("{}", t.time)),
        Bson::Symbol(s) | Bson::JavaScriptCode(s) => Some(s.clone()),
        _ => None,
    }
}

/// Every scalar → text; documents and arrays recurse; null stays null.
pub fn stringify(b: Bson) -> Bson {
    match b {
        Bson::Null | Bson::Undefined => Bson::Null,
        Bson::Document(d) => Bson::Document(d.into_iter().map(|(k, v)| (k, stringify(v))).collect()),
        Bson::Array(a) => Bson::Array(a.into_iter().map(stringify).collect()),
        other => scalar_text(&other).map_or(Bson::Null, Bson::String),
    }
}

fn is_old_params(list: &[Bson]) -> bool {
    list.iter().any(|p| p.as_document().is_some_and(|d| d.contains_key("key") && d.contains_key("value")))
}

/// GA4 typed value → its one value as text.
fn typed_value(value: Option<&Bson>) -> Option<String> {
    match value {
        Some(Bson::Document(d)) => ["string_value", "int_value", "double_value", "float_value"].iter().find_map(|k| d.get(*k).and_then(scalar_text)),
        Some(other) => scalar_text(other),
        None => None,
    }
}

/// `[{key, value}]` (GA4) or `[{k: v}]` (v2) → ordered (key, text) pairs.
fn params_pairs(list: Option<&Bson>) -> Vec<(String, Option<String>)> {
    let Some(Bson::Array(list)) = list else { return vec![] };
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut push = |k: String, v: Option<String>| match out.iter_mut().find(|(x, _)| *x == k) {
        Some(e) => e.1 = v,
        None => out.push((k, v)),
    };
    if is_old_params(list) {
        for p in list.iter().filter_map(Bson::as_document) {
            if let Ok(k) = p.get_str("key") {
                push(k.to_string(), typed_value(p.get("value")));
            }
        }
    } else {
        for entry in list.iter().filter_map(Bson::as_document) {
            for (k, v) in entry {
                let text = match v {
                    Bson::Null => None,
                    Bson::Document(_) | Bson::Array(_) => Some(serde_json::to_string(&v.clone().into_relaxed_extjson()).unwrap_or_default()),
                    other => scalar_text(other),
                };
                push(k.clone(), text);
            }
        }
    }
    out
}

/// Pairs → `[{every fixed key: text | null, …keys newer than the list}]`.
fn fixed_entry(pairs: &[(String, Option<String>)], keys: &[String]) -> Bson {
    let mut entry = Document::new();
    for k in keys {
        let v = pairs.iter().find(|(x, _)| x == k).and_then(|(_, v)| v.clone());
        entry.insert(k.clone(), v.map_or(Bson::Null, Bson::String));
    }
    for (k, v) in pairs {
        if !entry.contains_key(k) {
            entry.insert(k.clone(), v.clone().map_or(Bson::Null, Bson::String));
        }
    }
    Bson::Array(vec![Bson::Document(entry)])
}

/// One events row (GA4 layout, or already v2) → v2.
pub fn to_v2(row: Document, keys: &Keys) -> Document {
    let mut out = Document::new();
    for (k, v) in row {
        let value = match k.as_str() {
            "_id" => v,
            "event_params" => fixed_entry(&params_pairs(Some(&v)), &keys.event_params),
            "user_properties" => fixed_entry(&params_pairs(Some(&v)), &keys.user_properties),
            "items" => match v {
                Bson::Array(items) => Bson::Array(
                    items
                        .into_iter()
                        .map(|it| match it {
                            Bson::Document(d) => {
                                let mut item = Document::new();
                                for (ik, iv) in d {
                                    let x = if ik == "item_params" { fixed_entry(&params_pairs(Some(&iv)), &keys.item_params) } else { stringify(iv) };
                                    item.insert(ik, x);
                                }
                                if !item.contains_key("item_params") {
                                    item.insert("item_params", fixed_entry(&[], &keys.item_params));
                                }
                                Bson::Document(item)
                            }
                            other => stringify(other),
                        })
                        .collect(),
                ),
                Bson::Null => Bson::Array(vec![]),
                other => stringify(other),
            },
            _ => stringify(v),
        };
        out.insert(k, value);
    }
    out
}

/// Already v2 with every current key? (Then the start-up conversion leaves it alone.)
pub fn is_current(row: &Document, keys: &Keys) -> bool {
    if !matches!(row.get("event_timestamp"), Some(Bson::String(_)) | None | Some(Bson::Null)) {
        return false;
    }
    [("event_params", &keys.event_params), ("user_properties", &keys.user_properties)].iter().all(|(field, list)| match row.get(*field) {
        Some(Bson::Array(a)) if a.len() == 1 && !is_old_params(a) => a[0].as_document().is_some_and(|d| list.iter().all(|k| d.contains_key(k))),
        // A partial row without the field: to_v2 doesn't add it, so there is nothing to convert.
        None => true,
        _ => false,
    })
}

/// Keys used in some rows, in first-seen order.
fn keys_in(rows: &[Document]) -> Keys {
    let mut k = Keys::default();
    let add = |list: &mut Vec<String>, pairs: Vec<(String, Option<String>)>| {
        for (key, _) in pairs {
            if !list.contains(&key) {
                list.push(key);
            }
        }
    };
    for r in rows {
        add(&mut k.event_params, params_pairs(r.get("event_params")));
        add(&mut k.user_properties, params_pairs(r.get("user_properties")));
        if let Ok(items) = r.get_array("items") {
            for it in items.iter().filter_map(Bson::as_document) {
                add(&mut k.item_params, params_pairs(it.get("item_params")));
            }
        }
    }
    k
}

// ── Key registry ─────────────────────────────────────────────────────────────────────────────────

fn cache() -> &'static Mutex<HashMap<String, Keys>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, Keys>>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The dataset's fixed keys, extended with any new key in `rows` (persisted before it's used).
pub async fn keys_for(db: &Db, dataset: &str, rows: &[Document]) -> Result<Keys, BoxError> {
    let cached = cache().lock().expect("keys cache").get(dataset).cloned();
    let mut keys = match cached {
        Some(k) => k,
        None => match db.coll(KEYS_COLLECTION).find_one(doc! { "_id": dataset }).await? {
            Some(d) => Keys::from_document(&d),
            None => Keys::base(),
        },
    };
    let seen = keys_in(rows);
    let new = |have: &[String], seen: &[String]| seen.iter().filter(|k| !have.contains(k)).cloned().collect::<Vec<_>>();
    let (ne, nu, ni) = (new(&keys.event_params, &seen.event_params), new(&keys.user_properties, &seen.user_properties), new(&keys.item_params, &seen.item_params));
    let missing_registry = cached_registry_missing(dataset);
    if !ne.is_empty() || !nu.is_empty() || !ni.is_empty() || missing_registry {
        let all = |base: &[String], add: &[String]| base.iter().chain(add.iter()).cloned().collect::<Vec<_>>();
        // $addToSet keeps the order of first insertion and never duplicates, even with several servers
        db.coll(KEYS_COLLECTION)
            .update_one(
                doc! { "_id": dataset },
                doc! {
                    "$addToSet": {
                        "event_params": { "$each": all(&keys.event_params, &ne) },
                        "user_properties": { "$each": all(&keys.user_properties, &nu) },
                        "item_params": { "$each": all(&keys.item_params, &ni) },
                    },
                    "$set": { "schemaVersion": 2, "updatedAt": DateTime::now() },
                },
            )
            .upsert(true)
            .await?;
        if let Some(d) = db.coll(KEYS_COLLECTION).find_one(doc! { "_id": dataset }).await? {
            keys = Keys::from_document(&d);
        }
    }
    cache().lock().expect("keys cache").insert(dataset.to_string(), keys.clone());
    Ok(keys)
}

fn cached_registry_missing(dataset: &str) -> bool {
    !cache().lock().expect("keys cache").contains_key(dataset)
}

/// Rows of one table, ready to insert: GA4 layout in, v2 out.
pub async fn convert_for_insert(db: &Db, table: &str, rows: Vec<Document>) -> Result<Vec<Document>, BoxError> {
    let dataset = table.split_once('.').map_or(table, |(d, _)| d);
    let keys = keys_for(db, dataset, &rows).await?;
    Ok(rows.into_iter().map(|r| to_v2(r, &keys)).collect())
}

// ── One-time conversion of stored rows ───────────────────────────────────────────────────────────

#[derive(Debug, Default)]
pub struct Summary {
    pub tables: u64,
    pub rows: u64,
}

fn ordered_keys(found: &[(String, i64)], automatic: &[&str], always: &[&str]) -> Vec<String> {
    let names: Vec<&str> = found.iter().map(|(k, _)| k.as_str()).collect();
    let mut out: Vec<String> = automatic.iter().filter(|k| names.contains(k) || always.contains(k)).map(|k| k.to_string()).collect();
    let mut rest: Vec<&str> = names.into_iter().filter(|k| !automatic.contains(k)).collect();
    rest.sort_unstable();
    out.extend(rest.into_iter().map(str::to_string));
    out
}

async fn discover(db: &Db, tables: &[String]) -> Result<Keys, BoxError> {
    let mut counts: [HashMap<String, i64>; 3] = Default::default();
    for t in tables {
        let c = db.coll(t);
        for (i, field) in ["event_params", "user_properties"].iter().enumerate() {
            let pipeline = vec![
                doc! { "$project": { "p": format!("${field}") } },
                doc! { "$unwind": "$p" },
                doc! { "$project": { "k": { "$cond": [{ "$ifNull": ["$p.key", false] }, [{ "k": "$p.key", "v": 1 }], { "$objectToArray": "$p" }] } } },
                doc! { "$unwind": "$k" },
                doc! { "$match": { "k.v": { "$ne": null } } },
                doc! { "$group": { "_id": "$k.k", "n": { "$sum": 1 } } },
            ];
            let found: Vec<Document> = c.aggregate(pipeline).await?.try_collect().await?;
            for d in found {
                if let (Ok(k), n) = (d.get_str("_id"), d.get_i32("n").map(i64::from).or_else(|_| d.get_i64("n")).unwrap_or(0)) {
                    *counts[i].entry(k.to_string()).or_default() += n;
                }
            }
        }
        let pipeline = vec![
            doc! { "$project": { "i": "$items" } },
            doc! { "$unwind": "$i" },
            doc! { "$project": { "p": "$i.item_params" } },
            doc! { "$unwind": "$p" },
            doc! { "$project": { "k": { "$cond": [{ "$ifNull": ["$p.key", false] }, [{ "k": "$p.key", "v": 1 }], { "$objectToArray": "$p" }] } } },
            doc! { "$unwind": "$k" },
            doc! { "$group": { "_id": "$k.k", "n": { "$sum": 1 } } },
        ];
        let found: Vec<Document> = c.aggregate(pipeline).await?.try_collect().await?;
        for d in found {
            if let Ok(k) = d.get_str("_id") {
                *counts[2].entry(k.to_string()).or_default() += 1;
            }
        }
    }
    let list = |m: &HashMap<String, i64>| m.iter().map(|(k, n)| (k.clone(), *n)).collect::<Vec<_>>();
    let mut items: Vec<String> = counts[2].keys().cloned().collect();
    items.sort_unstable();
    Ok(Keys {
        event_params: ordered_keys(&list(&counts[0]), &AUTOMATIC_EVENT_KEYS, &BASE_EVENT_KEYS),
        user_properties: ordered_keys(&list(&counts[1]), &["first_open_time"], &[]),
        item_params: items,
    })
}

/// Progress of the conversion, kept in dm_migrations so the console (and you) can see it:
/// GET /admin/analytics/event-schema-v2/status.
const STATUS: &str = "event_schema_v2_status";

async fn progress(db: &Db, set: Document) {
    let mut set = set;
    set.insert("updatedAt", DateTime::now());
    let _ = db.coll(MIGRATIONS).update_one(doc! { "_id": STATUS }, doc! { "$set": set }).upsert(true).await;
}

/// Whether to copy each table to <db>_backup_v1 first. DM_EVENT_SCHEMA_BACKUP=0 turns it off
/// (e.g. when the database user can't write another database, or the storage quota is too small).
pub fn backup_enabled() -> bool {
    !std::env::var("DM_EVENT_SCHEMA_BACKUP").is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
}

/// Converts every stored events table (all apps) to v2. Backs each table up first, once (unless
/// `backup` is false). Rows are streamed in pages, so memory stays small on any table size; a table
/// that fails is recorded and the others still convert. Safe to repeat: converted rows are skipped.
pub async fn run(db: &Db) -> Result<Summary, BoxError> {
    run_with(db, backup_enabled()).await
}

pub async fn run_with(db: &Db, backup: bool) -> Result<Summary, BoxError> {
    let names = db.database.list_collection_names().filter(doc! { "name": { "$regex": "^analytics_" } }).await?;
    let mut by_dataset: HashMap<String, Vec<String>> = HashMap::new();
    for name in names {
        let Some((dataset, short)) = name.split_once('.') else { continue };
        if matches!(parse_table(short), Some((Kind::Events, _))) {
            by_dataset.entry(dataset.to_string()).or_default().push(name.clone());
        }
    }
    let backup_db = format!("{}_backup_v1", db.database.name());
    let mut summary = Summary::default();
    let mut failures: Vec<String> = Vec::new();
    progress(db, doc! { "state": "running", "startedAt": DateTime::now(), "backup": backup, "error": Bson::Null, "failures": [] }).await;
    println!("[Analytics] event schema v2: checking {} datasets (backup {})", by_dataset.len(), if backup { "on" } else { "off" });
    for (dataset, mut tables) in by_dataset {
        tables.sort();
        let found = discover(db, &tables).await?;
        // merge into the registry (existing order first) and refresh the cache
        let existing = db.coll(KEYS_COLLECTION).find_one(doc! { "_id": &dataset }).await?.map(|d| Keys::from_document(&d)).unwrap_or_default();
        let merge = |a: &[String], b: &[String]| {
            let mut out = a.to_vec();
            for k in b {
                if !out.contains(k) {
                    out.push(k.clone());
                }
            }
            out
        };
        let keys = Keys {
            event_params: merge(&existing.event_params, &found.event_params),
            user_properties: merge(&existing.user_properties, &found.user_properties),
            item_params: merge(&existing.item_params, &found.item_params),
        };
        db.coll(KEYS_COLLECTION)
            .update_one(
                doc! { "_id": &dataset },
                doc! { "$set": { "event_params": &keys.event_params, "user_properties": &keys.user_properties, "item_params": &keys.item_params, "schemaVersion": 2, "updatedAt": DateTime::now() } },
            )
            .upsert(true)
            .await?;
        cache().lock().expect("keys cache").insert(dataset.clone(), keys.clone());

        for t in tables {
            match convert_table(db, &t, &keys, backup.then_some(backup_db.as_str())).await {
                Ok(0) => {}
                Ok(n) => {
                    println!("[Analytics] event schema v2: {t}: {n} rows converted");
                    summary.tables += 1;
                    summary.rows += n;
                    progress(db, doc! { "table": &t, "rows": summary.rows as i64, "tables": summary.tables as i64 }).await;
                }
                Err(err) => {
                    eprintln!("[Analytics] event schema v2: {t} not converted: {err}");
                    failures.push(format!("{t}: {err}"));
                    progress(db, doc! { "failures": &failures }).await;
                }
            }
        }
    }
    if failures.is_empty() {
        progress(db, doc! { "state": "done", "finishedAt": DateTime::now(), "rows": summary.rows as i64, "tables": summary.tables as i64 }).await;
        Ok(summary)
    } else {
        let error = format!("{} table(s) not converted — {}", failures.len(), failures.join("; "));
        progress(db, doc! { "state": "failed", "finishedAt": DateTime::now(), "error": &error, "rows": summary.rows as i64, "tables": summary.tables as i64 }).await;
        Err(error.into())
    }
}

/// One table: backup (once), then stream the rows and replace those not yet in v2, 500 at a time.
async fn convert_table(db: &Db, table: &str, keys: &Keys, backup_db: Option<&str>) -> Result<u64, BoxError> {
    let coll = db.coll(table);
    let mut backed_up = backup_db.is_none();
    let mut converted = 0u64;
    let mut cursor = coll.find(doc! {}).batch_size(500).await?;
    let mut page: Vec<Document> = Vec::with_capacity(500);
    loop {
        let next = cursor.try_next().await?;
        let done = next.is_none();
        if let Some(row) = next {
            if !is_current(&row, keys) {
                page.push(row);
            }
        }
        if page.len() >= 500 || (done && !page.is_empty()) {
            if !backed_up {
                let target = backup_db.expect("backup db");
                let exists = db.database.client().database(target).list_collection_names().filter(doc! { "name": table }).await?.len() > 0;
                if !exists {
                    let copy: Result<Vec<Document>, _> =
                        coll.aggregate(vec![doc! { "$match": {} }, doc! { "$out": { "db": target, "coll": table } }]).await?.try_collect().await;
                    copy.map_err(|e| format!("backup to {target}.{table} failed ({e}) — set DM_EVENT_SCHEMA_BACKUP=0 to convert without a backup"))?;
                }
                backed_up = true;
            }
            let batch = std::mem::take(&mut page);
            let n = batch.len() as u64;
            let results: Vec<Result<(), mongodb::error::Error>> = futures_util::stream::iter(batch.into_iter().map(|row| {
                let coll = coll.clone();
                let id = row.get("_id").cloned().unwrap_or(Bson::Null);
                let next = to_v2(row, keys);
                async move { coll.replace_one(doc! { "_id": id }, next).await.map(|_| ()) }
            }))
            .buffer_unordered(64)
            .collect()
            .await;
            for r in results {
                r?;
            }
            converted += n;
        }
        if done {
            return Ok(converted);
        }
    }
}

/// GET /admin/analytics/event-schema-v2/status — per events table: rows still in the old layout,
/// plus the last conversion run (state, failures, error).
pub async fn status(State(state): State<AppState>) -> Result<Response, Response> {
    let db = &state.db;
    let names = db.database.list_collection_names().filter(doc! { "name": { "$regex": "^analytics_" } }).await.map_err(db_error)?;
    let mut tables = Vec::new();
    let mut old_total = 0u64;
    for name in names {
        let Some((_, short)) = name.split_once('.') else { continue };
        if !matches!(parse_table(short), Some((Kind::Events, _))) {
            continue;
        }
        let coll = db.coll(&name);
        let rows = coll.estimated_document_count().await.map_err(db_error)?;
        // old rows: numeric event_timestamp or GA4 {key, value} params
        let old = coll
            .count_documents(doc! { "$or": [ { "event_timestamp": { "$type": "number" } }, { "event_params.key": { "$exists": true } }, { "user_properties.key": { "$exists": true } } ] })
            .await
            .map_err(db_error)?;
        old_total += old;
        tables.push(json!({ "table": name, "rows": rows, "old_layout_rows": old }));
    }
    tables.sort_by(|a, b| b["table"].as_str().cmp(&a["table"].as_str()));
    let run = db.coll(MIGRATIONS).find_one(doc! { "_id": STATUS }).await.map_err(db_error)?;
    let marker = db.coll(MIGRATIONS).find_one(doc! { "_id": MARKER }).await.map_err(db_error)?;
    let to_json = |d: Option<Document>| d.map(crate::dm::admin::to_json);
    ok(json!({
        "server_version": env!("CARGO_PKG_VERSION"),
        "converted": old_total == 0,
        "old_layout_rows": old_total,
        "backup": backup_enabled(),
        "last_run": to_json(run),
        "startup_marker": to_json(marker),
        "tables": tables,
    }))
}

#[derive(serde::Deserialize, Default)]
pub struct MigrateQuery {
    backup: Option<bool>,
}

/// Start-up: converts stored rows once (marker in dm_migrations). DM_EVENT_SCHEMA_MIGRATION=0 skips it.
pub fn spawn_once(db: Db) {
    if std::env::var("DM_EVENT_SCHEMA_MIGRATION").is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false")) {
        return;
    }
    tokio::spawn(async move {
        let markers = db.coll(MIGRATIONS);
        match markers.find_one(doc! { "_id": MARKER }).await {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(err) => return eprintln!("[Analytics] event schema v2 migration: {err}"),
        }
        // firebase_* → DM_* first (rename.rs works on the GA4 layout); it's idempotent
        if let Err(err) = super::rename::run(&db).await {
            eprintln!("[Analytics] DM_ key rename before the v2 conversion: {err}");
        }
        match run(&db).await {
            Ok(s) => {
                if s.rows > 0 {
                    println!("[Analytics] event schema v2: converted {} rows in {} tables (backups in {}_backup_v1)", s.rows, s.tables, db.database.name());
                }
                let _ = markers.insert_one(doc! { "_id": MARKER, "done_at": DateTime::now(), "rows": s.rows as i64 }).await;
            }
            Err(err) => eprintln!("[Analytics] event schema v2 migration failed (retried at next start): {err}"),
        }
    });
}

/// POST /admin/analytics/migrate-event-schema-v2 — converts now (idempotent).
/// `?backup=false` converts without copying the tables first.
pub async fn migrate_now(State(state): State<AppState>, axum::extract::Query(q): axum::extract::Query<MigrateQuery>) -> Result<Response, Response> {
    match run_with(&state.db, q.backup.unwrap_or_else(backup_enabled)).await {
        Ok(s) => ok(json!({ "tables": s.tables, "rows": s.rows })),
        Err(err) => Err(crate::dm::admin::error(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &err.to_string())),
    }
}

/// GET /admin/analytics/:app_id/param-keys — the app's fixed keys.
pub async fn param_keys(State(state): State<AppState>, axum::extract::Path(app_id): axum::extract::Path<String>) -> Result<Response, Response> {
    let dataset = super::tables::dataset(&app_id);
    let keys = keys_for(&state.db, &dataset, &[]).await.map_err(db_error)?;
    ok(json!({ "dataset": dataset, "event_params": keys.event_params, "user_properties": keys.user_properties, "item_params": keys.item_params }))
}

// ── Reading rows (both layouts) ──────────────────────────────────────────────────────────────────

/// A parameter's value: v2 `event_params[0].<key>` (text) or GA4 `{key, value}` (typed).
pub fn param_in(field: &str, key: &str) -> Bson {
    let list = doc! { "$ifNull": [format!("${field}"), []] };
    Bson::Document(doc! {
        "$let": {
            "vars": { "first": { "$arrayElemAt": [list.clone(), 0] } },
            "in": { "$cond": [
                { "$eq": [{ "$type": "$$first.key" }, "missing"] },
                { "$getField": { "field": key, "input": { "$ifNull": ["$$first", {}] } } },
                { "$let": {
                    "vars": { "p": { "$first": { "$filter": { "input": list, "as": "p", "cond": { "$eq": ["$$p.key", key] } } } } },
                    "in": { "$ifNull": ["$$p.value.string_value", "$$p.value.int_value", "$$p.value.double_value", "$$p.value.float_value"] },
                } },
            ] },
        }
    })
}

pub fn param(key: &str) -> Bson {
    param_in("event_params", key)
}

/// `{key: value}` of a params field, without null keys (console views).
pub fn params_object(field: &str) -> Bson {
    let list = doc! { "$ifNull": [format!("${field}"), []] };
    Bson::Document(doc! {
        "$let": {
            "vars": { "first": { "$arrayElemAt": [list.clone(), 0] } },
            "in": { "$cond": [
                { "$eq": [{ "$type": "$$first.key" }, "missing"] },
                { "$arrayToObject": { "$filter": { "input": { "$objectToArray": { "$ifNull": ["$$first", {}] } }, "cond": { "$ne": ["$$this.v", null] } } } },
                { "$arrayToObject": { "$map": {
                    "input": list,
                    "as": "p",
                    "in": { "k": "$$p.key", "v": { "$ifNull": ["$$p.value.string_value", "$$p.value.int_value", "$$p.value.double_value", "$$p.value.float_value"] } },
                } } },
            ] },
        }
    })
}

/// `[{k, v}]` of a params field without null values (for per-key statistics).
pub fn params_pairs_expr(field: &str) -> Bson {
    Bson::Document(doc! { "$filter": { "input": { "$objectToArray": params_object(field) }, "cond": { "$ne": ["$$this.v", null] } } })
}

/// Text or number → double (null when it isn't a number).
pub fn num(e: impl Into<Bson>) -> Bson {
    Bson::Document(doc! { "$convert": { "input": e.into(), "to": "double", "onError": null, "onNull": null } })
}

/// Text or number → long.
pub fn long(e: impl Into<Bson>) -> Bson {
    Bson::Document(doc! { "$convert": { "input": e.into(), "to": "long", "onError": null, "onNull": null } })
}

/// event_timestamp in [from, to) µs, stored as text (v2) or a number (older rows).
pub fn timestamp_range(from_us: i64, to_us: Option<i64>) -> Document {
    let mut n = doc! { "$gte": from_us };
    let mut s = doc! { "$gte": from_us.to_string() };
    if let Some(to) = to_us {
        n.insert("$lt", to);
        s.insert("$lt", to.to_string());
    }
    doc! { "$or": [{ "event_timestamp": n }, { "event_timestamp": s }] }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys { event_params: vec!["ga_session_id".into(), "currency".into(), "value".into()], user_properties: vec!["membership".into()], item_params: vec!["discount_percent".into()] }
    }

    // spec: TBL-020
    #[test]
    fn ga4_row_becomes_fixed_keys_and_text() {
        let row = doc! {
            "_id": "e1", "event_timestamp": 1_764_150_000_000_000_i64, "event_name": "add_to_cart",
            "event_params": [
                { "key": "currency", "value": { "string_value": "INR", "int_value": null, "float_value": null, "double_value": null } },
                { "key": "value", "value": { "string_value": null, "int_value": null, "float_value": null, "double_value": 499.0 } },
                { "key": "custom_flag", "value": { "string_value": null, "int_value": 1_i64, "float_value": null, "double_value": null } },
            ],
            "user_properties": [{ "key": "membership", "value": { "string_value": "gold", "set_timestamp_micros": 5_i64 } }],
            "ecommerce": { "tax_value": 14.850000000000001, "unique_items": 1_i64 },
            "items": [{ "item_id": "SKU", "price": 499.0, "quantity": 2_i64, "is_gift": true, "item_params": [{ "key": "discount_percent", "value": { "string_value": null, "int_value": null, "float_value": null, "double_value": 10.0 } }] }],
            "geo": { "city": null },
        };
        let v2 = to_v2(row, &keys());
        assert_eq!(v2.get_str("_id").unwrap(), "e1");
        assert_eq!(v2.get_str("event_timestamp").unwrap(), "1764150000000000");
        let params = v2.get_array("event_params").unwrap();
        assert_eq!(params.len(), 1);
        let p = params[0].as_document().unwrap();
        let names: Vec<&str> = p.keys().map(String::as_str).collect();
        assert_eq!(names, vec!["ga_session_id", "currency", "value", "custom_flag"]); // fixed keys, then a newer one
        assert_eq!(p.get("ga_session_id"), Some(&Bson::Null));
        assert_eq!(p.get_str("currency").unwrap(), "INR");
        assert_eq!(p.get_str("value").unwrap(), "499");
        assert_eq!(p.get_str("custom_flag").unwrap(), "1");
        assert_eq!(v2.get_array("user_properties").unwrap()[0].as_document().unwrap().get_str("membership").unwrap(), "gold");
        assert_eq!(v2.get_document("ecommerce").unwrap().get_str("tax_value").unwrap(), "14.85");
        let item = v2.get_array("items").unwrap()[0].as_document().unwrap();
        assert_eq!(item.get_str("price").unwrap(), "499");
        assert_eq!(item.get_str("quantity").unwrap(), "2");
        assert_eq!(item.get_str("is_gift").unwrap(), "true");
        assert_eq!(item.get_array("item_params").unwrap()[0].as_document().unwrap().get_str("discount_percent").unwrap(), "10");
        assert_eq!(v2.get_document("geo").unwrap().get("city"), Some(&Bson::Null));
    }

    // spec: TBL-020
    #[test]
    fn converting_twice_changes_nothing_and_new_keys_are_added() {
        let row = doc! { "_id": "e2", "event_timestamp": 1_i64, "event_params": [{ "key": "currency", "value": { "string_value": "INR" } }], "user_properties": [], "items": [] };
        let once = to_v2(row, &keys());
        assert!(is_current(&once, &keys()));
        assert_eq!(to_v2(once.clone(), &keys()), once);
        let mut more = keys();
        more.event_params.push("coupon".into());
        assert!(!is_current(&once, &more));
        let again = to_v2(once, &more);
        assert_eq!(again.get_array("event_params").unwrap()[0].as_document().unwrap().get("coupon"), Some(&Bson::Null));
    }

    #[test]
    fn numbers_as_text() {
        assert_eq!(number_text(499.0).unwrap(), "499");
        assert_eq!(number_text(0.1 + 0.2).unwrap(), "0.3");
        assert_eq!(number_text(5.988).unwrap(), "5.988");
        assert_eq!(number_text(-4721.0).unwrap(), "-4721");
        assert!(number_text(f64::NAN).is_none());
        // The SDKs' debug logs print the same text (DMStoredText on iOS and Android).
        assert_eq!(number_text(14.850000000000001).unwrap(), "14.85");
        assert_eq!(number_text(0.00001).unwrap(), "0.00001");
        assert_eq!(number_text(1e20).unwrap(), "100000000000000000000");
        assert_eq!(number_text(1234567.891).unwrap(), "1234567.891");
        assert_eq!(number_text(1.0 / 3.0).unwrap(), "0.333333333333333");
        assert_eq!(number_text(-2.5e-7).unwrap(), "-0.00000025");
    }
}
