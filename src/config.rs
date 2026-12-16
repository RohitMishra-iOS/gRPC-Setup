//! Runtime configuration, read once from the environment (.env locally, Render env vars in prod).

use crate::env_nonempty;

#[derive(Clone, Debug)]
pub struct ApnsConfig {
    /// Contents of the .p8 key (PEM). Either APNS_KEY_P8 (inline, `\n` escapes allowed) or
    /// APNS_KEY_PATH (file path) must be set.
    pub key_pem: String,
    pub key_id: String,
    pub team_id: String,
    /// apns-topic fallback (normally the device's own bundle id is used).
    pub default_topic: Option<String>,
    /// APNS_BASE_URL: send to this address instead of Apple's (a proxy or a test double). An
    /// `http://` address is spoken as HTTP/1.1. None = api(.sandbox).push.apple.com.
    pub base_url: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// CORS — comma-separated origins or "*".
    pub allowed_origins: String,
    /// API keys accepted on the dm.sdk.v1 services and /v1/symbols. Each entry is either `key`
    /// (valid for every app) or `app_id:key` (valid for that app only). Empty = auth disabled.
    pub api_keys: Vec<(Option<String>, String)>,
    /// Key for /admin/* routes. None = admin API disabled.
    pub admin_key: Option<String>,
    /// Raw crash/performance/analytics documents are deleted after this many days (TTL index).
    /// 0 = keep forever.
    pub retention_days: u32,
    /// Analytics: daily tables older than this many days are dropped (0 = keep forever).
    pub analytics_retention_days: u32,
    /// Analytics tables settings (GA4 export layout, dm-specs TBL-*).
    pub analytics: AnalyticsConfig,
    /// Remote Config fetches allowed per installation per hour (app-initiated / real-time).
    pub rc_fetches_per_hour: u32,
    pub rc_realtime_checks_per_hour: u32,
    /// How long a real-time Remote Config check waits for a publish before answering NO_CHANGE.
    pub rc_realtime_hold_seconds: u64,
    /// Crash alerts: Slack-compatible webhook (POST {"text": …}). None = log only.
    pub alert_webhook_url: Option<String>,
    /// Crashes of one issue within an hour that trigger a velocity alert.
    pub velocity_alert_threshold: u64,
    pub apns: Option<ApnsConfig>,
    /// Max upload size for /v1/symbols (dSYM zips can be large).
    pub symbols_max_bytes: usize,
    /// Local cache for extracted dSYM DWARF files.
    pub dsym_cache_dir: std::path::PathBuf,
    /// Platform services (Installations, App Check, Auth, Storage, Functions, Database).
    pub platform: PlatformConfig,
    /// Reject /events and CheckStatus batches without a valid API key (DM_EVENTS_REQUIRE_API_KEY).
    /// Off by default so 1.x iOS builds (which send no key) keep working; a key that *is* sent is
    /// always checked against the batch's app_id.
    /// Events (/events, CheckStatus) without an x-api-key are rejected. Default true; set
    /// DM_EVENTS_REQUIRE_API_KEY=false only while old app versions that send no key are still live
    /// (a key that *is* sent is always checked).
    pub events_require_api_key: bool,
    /// iOS / Android SDK calls must come from an app registered in the project (DM Console →
    /// Add app). Default true; DM_REQUIRE_REGISTERED_APPS=false turns it off unless a project sets
    /// its own (PUT /admin/projects/:project/registration).
    pub require_registered_apps: bool,
    /// DM_ALLOW_UNAUTHENTICATED=true: run without DM_API_KEYS (no key checks at all). Local
    /// development only; without it the server refuses to start when DM_API_KEYS is unset.
    pub allow_unauthenticated: bool,
}

/// Settings of the GA4-layout analytics tables (dm-specs 15-analytics-tables).
#[derive(Clone, Debug)]
pub struct AnalyticsConfig {
    /// Property time zone for event_date and the daily table suffix (DM_ANALYTICS_TIMEZONE).
    pub timezone: chrono_tz::Tz,
    pub timezone_problem: Option<String>,
    /// Property currency for user_ltv (DM_ANALYTICS_CURRENCY, ISO 4217, default USD).
    pub currency: String,
    /// USD per unit of each currency for *_in_usd fields (DM_USD_RATES=INR:0.012,EUR:1.08).
    pub usd_rates: std::collections::HashMap<String, f64>,
    pub usd_rates_problems: Vec<String>,
    /// Fill geo from CDN headers (cf-ipcountry, …). Only behind a CDN that sets them; a client
    /// could forge them otherwise (DM_TRUST_GEO_HEADERS).
    pub trust_geo_headers: bool,
    /// Write pseudonymous_users_YYYYMMDD / users_YYYYMMDD (DM_ANALYTICS_USER_TABLES, default true).
    pub user_tables: bool,
}

impl AnalyticsConfig {
    pub fn from_env() -> Self {
        let (timezone, timezone_problem) = match env_nonempty("DM_ANALYTICS_TIMEZONE") {
            None => (chrono_tz::UTC, None),
            Some(name) => match name.parse::<chrono_tz::Tz>() {
                Ok(tz) => (tz, None),
                Err(_) => (chrono_tz::UTC, Some(format!("DM_ANALYTICS_TIMEZONE: '{name}' is not an IANA time zone (e.g. Asia/Kolkata)"))),
            },
        };
        let mut usd_rates = std::collections::HashMap::from([("USD".to_string(), 1.0)]);
        let mut usd_rates_problems = Vec::new();
        for entry in env_nonempty("DM_USD_RATES").unwrap_or_default().split(',').map(str::trim).filter(|e| !e.is_empty()) {
            match entry.split_once(':').map(|(c, r)| (c.trim().to_ascii_uppercase(), r.trim().parse::<f64>())) {
                Some((code, Ok(rate))) if is_currency(&code) && rate.is_finite() && rate > 0.0 => {
                    usd_rates.insert(code, rate);
                }
                _ => usd_rates_problems.push(format!("DM_USD_RATES: '{entry}' must be CODE:rate, e.g. INR:0.012")),
            }
        }
        Self {
            timezone,
            timezone_problem,
            currency: env_nonempty("DM_ANALYTICS_CURRENCY").map(|c| c.to_ascii_uppercase()).unwrap_or_else(|| "USD".into()),
            usd_rates,
            usd_rates_problems,
            trust_geo_headers: env_nonempty("DM_TRUST_GEO_HEADERS").is_some_and(|v| v == "true" || v == "1"),
            user_tables: !env_nonempty("DM_ANALYTICS_USER_TABLES").is_some_and(|v| v == "false" || v == "0"),
        }
    }

    /// Amount in `currency` → USD, when the rate is known.
    pub fn to_usd(&self, amount: f64, currency: &str) -> Option<f64> {
        self.usd_rates.get(&currency.to_ascii_uppercase()).map(|rate| round6(amount * rate))
    }

    /// Amount in `currency` → the property currency, when both rates are known.
    pub fn to_property_currency(&self, amount: f64, currency: &str) -> Option<f64> {
        if currency.eq_ignore_ascii_case(&self.currency) {
            return Some(amount);
        }
        let usd = self.to_usd(amount, currency)?;
        self.usd_rates.get(&self.currency).map(|rate| round6(usd / rate))
    }
}

/// ISO 4217 shape: three ASCII letters.
pub fn is_currency(code: &str) -> bool {
    code.len() == 3 && code.chars().all(|c| c.is_ascii_alphabetic())
}

fn round6(v: f64) -> f64 {
    (v * 1e6).round() / 1e6
}

/// Settings for the /v1 platform services. See README "Platform services".
#[derive(Clone, Debug)]
pub struct PlatformConfig {
    /// Signs every token the server issues (installation, App Check, ID, custom, refresh).
    /// Unset → a random secret per process (tokens stop working after a restart).
    pub token_secret: String,
    pub token_secret_is_random: bool,
    /// `iss`/`aud` of ID tokens.
    pub project_id: String,
    /// Products that reject requests without a valid App Check token:
    /// any of auth, storage, functions, database, rpc (or "all").
    pub appcheck_enforce: Vec<String>,
    /// Debug tokens accepted by the debug provider (also manageable from the console).
    pub appcheck_debug_tokens: Vec<String>,
    pub appcheck_ttl_seconds: u64,
    /// DeviceCheck (.p8 with DeviceCheck enabled; falls back to the APNs key).
    pub devicecheck_key_pem: Option<String>,
    pub devicecheck_key_id: Option<String>,
    pub devicecheck_team_id: Option<String>,
    pub devicecheck_development: bool,
    /// Play Integrity: service-account JSON with the Play Integrity API enabled.
    pub play_integrity_service_account: Option<String>,
    pub auth_allow_anonymous: bool,
    pub auth_allow_signup: bool,
    /// Google OAuth client ids accepted as `aud` of Google ID tokens.
    pub auth_google_client_ids: Vec<String>,
    /// Apple Sign-In audiences (bundle ids / service ids).
    pub auth_apple_audiences: Vec<String>,
    /// POST {type, email, link, code} here to send verification / reset emails.
    pub auth_email_webhook: Option<String>,
    /// Base URL of the page that handles email action links (?mode=…&oobCode=…).
    pub auth_action_url: Option<String>,
    /// HMAC secret sent to callable-function endpoints (X-DM-Signature).
    pub functions_secret: Option<String>,
    pub storage_max_bytes: usize,
    /// Password policy: minimum length (DM_AUTH_PASSWORD_MIN_LENGTH, 6–128, default 6) and
    /// required character classes (DM_AUTH_PASSWORD_REQUIRE: any of upper,lower,digit,symbol).
    pub password_min_length: usize,
    pub password_require: Vec<String>,
    /// Hosts allowed in continueUrl of email actions (DM_AUTH_AUTHORIZED_DOMAINS), like Firebase's
    /// authorized domains. Default: localhost + the host of DM_AUTH_ACTION_URL.
    pub authorized_domains: Vec<String>,
}

impl Config {
    pub fn from_env() -> Self {
        let api_keys = env_nonempty("DM_API_KEYS")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|entry| match entry.split_once(':') {
                        Some((app, key)) => (Some(app.to_string()), key.to_string()),
                        None => (None, entry.to_string()),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let apns = Self::apns_from_env();

        Self {
            allowed_origins: env_nonempty("ALLOWED_ORIGINS").unwrap_or_else(|| "*".into()),
            api_keys,
            admin_key: env_nonempty("DM_ADMIN_KEY"),
            retention_days: parse_env("DM_RETENTION_DAYS", 90),
            analytics_retention_days: parse_env("DM_ANALYTICS_RETENTION_DAYS", 0),
            analytics: AnalyticsConfig::from_env(),
            rc_fetches_per_hour: parse_env("DM_RC_FETCHES_PER_HOUR", 30),
            rc_realtime_checks_per_hour: parse_env("DM_RC_REALTIME_CHECKS_PER_HOUR", 120),
            rc_realtime_hold_seconds: parse_env("DM_RC_REALTIME_HOLD_SECONDS", 45),
            alert_webhook_url: env_nonempty("DM_ALERT_WEBHOOK_URL"),
            velocity_alert_threshold: parse_env("DM_VELOCITY_ALERT_THRESHOLD", 25),
            apns,
            symbols_max_bytes: parse_env::<usize>("DM_SYMBOLS_MAX_MB", 512) * 1024 * 1024,
            dsym_cache_dir: env_nonempty("DM_DSYM_CACHE_DIR")
                .map(Into::into)
                .unwrap_or_else(|| std::env::temp_dir().join("dm-dsym-cache")),
            platform: PlatformConfig::from_env(),
            events_require_api_key: !env_nonempty("DM_EVENTS_REQUIRE_API_KEY").is_some_and(|v| v == "false" || v == "0"),
            require_registered_apps: !env_nonempty("DM_REQUIRE_REGISTERED_APPS").is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "false" | "0" | "no" | "off")),
            allow_unauthenticated: env_nonempty("DM_ALLOW_UNAUTHENTICATED").is_some_and(|v| v == "true" || v == "1"),
        }
    }

    /// Configuration problems: (fatal, message). Fatal ones stop the server at startup.
    pub fn problems(&self) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        if self.api_keys.is_empty() && !self.allow_unauthenticated {
            out.push((true, "DM_API_KEYS is not set, so every client request would be accepted without an API key. \
                Set DM_API_KEYS=<app_id>:<key>,… (e.g. dmart-ready:dm_app_…), or DM_ALLOW_UNAUTHENTICATED=true for local development only".to_string()));
        }
        for (app, key) in &self.api_keys {
            if let Some(app) = app {
                if !crate::validate::is_safe_id(app) || app.len() > crate::validate::limits::ID {
                    out.push((true, format!("DM_API_KEYS: app id '{app}' must be 1-128 characters of A-Z a-z 0-9 . _ : -")));
                }
            }
            if key.len() < 16 {
                out.push((false, format!("DM_API_KEYS: the key for '{}' is shorter than 16 characters — use a long random key", app.as_deref().unwrap_or("*"))));
            }
        }
        if let Some(problem) = &self.analytics.timezone_problem {
            out.push((true, problem.clone()));
        }
        if !is_currency(&self.analytics.currency) {
            out.push((true, "DM_ANALYTICS_CURRENCY must be a 3-letter ISO 4217 code, e.g. INR".into()));
        }
        for problem in &self.analytics.usd_rates_problems {
            out.push((true, problem.clone()));
        }
        if let Some(admin) = &self.admin_key {
            if admin.len() < 16 {
                out.push((false, "DM_ADMIN_KEY is shorter than 16 characters — use a long random key".into()));
            }
        }
        let secret = &self.platform.token_secret;
        if !self.platform.token_secret_is_random && secret.len() < 16 {
            out.push((true, "DM_TOKEN_SECRET must be at least 16 characters (32+ random characters recommended)".into()));
        } else if !self.platform.token_secret_is_random && secret.len() < 32 {
            out.push((false, "DM_TOKEN_SECRET is shorter than 32 characters".into()));
        }
        for (name, value) in [("DM_ALERT_WEBHOOK_URL", &self.alert_webhook_url), ("DM_AUTH_EMAIL_WEBHOOK", &self.platform.auth_email_webhook), ("DM_AUTH_ACTION_URL", &self.platform.auth_action_url)] {
            if let Some(url) = value {
                if !crate::validate::is_url(url, false) {
                    out.push((true, format!("{name} must be an http(s) URL")));
                }
            }
        }
        if self.allowed_origins != "*" {
            for origin in self.allowed_origins.split(',').map(str::trim).filter(|o| !o.is_empty()) {
                if !crate::validate::is_url(origin, false) {
                    out.push((true, format!("ALLOWED_ORIGINS: '{origin}' must be an origin like https://console.dmart.in or *")));
                }
            }
        }
        for product in &self.platform.appcheck_enforce {
            if !["auth", "storage", "functions", "database", "rpc", "all"].contains(&product.as_str()) {
                out.push((true, format!("DM_APPCHECK_ENFORCE: unknown product '{product}' (auth, storage, functions, database, rpc, all)")));
            }
        }
        for class in &self.platform.password_require {
            if !["upper", "lower", "digit", "symbol"].contains(&class.as_str()) {
                out.push((true, format!("DM_AUTH_PASSWORD_REQUIRE: unknown class '{class}' (upper, lower, digit, symbol)")));
            }
        }
        if self.rc_fetches_per_hour == 0 {
            out.push((false, "DM_RC_FETCHES_PER_HOUR is 0 — every app fetch will be throttled".into()));
        }
        out
    }

    fn apns_from_env() -> Option<ApnsConfig> {
        let key_pem = env_nonempty("APNS_KEY_P8")
            .map(|k| k.replace("\\n", "\n"))
            .or_else(|| env_nonempty("APNS_KEY_PATH").and_then(|p| std::fs::read_to_string(p).ok()))?;
        Some(ApnsConfig {
            key_pem,
            key_id: env_nonempty("APNS_KEY_ID")?,
            team_id: env_nonempty("APNS_TEAM_ID")?,
            default_topic: env_nonempty("APNS_TOPIC"),
            base_url: env_nonempty("APNS_BASE_URL").map(|u| u.trim_end_matches('/').to_string()),
        })
    }

    pub fn auth_enabled(&self) -> bool {
        !self.api_keys.is_empty()
    }

    /// True if `key` may act for `app_id`.
    pub fn key_allows(&self, key: &str, app_id: &str) -> bool {
        self.api_keys.iter().any(|(app, k)| {
            constant_time_eq(k.as_bytes(), key.as_bytes()) && app.as_deref().map_or(true, |a| a == app_id)
        })
    }
}

impl PlatformConfig {
    pub fn from_env() -> Self {
        let list = |key: &str| -> Vec<String> {
            env_nonempty(key)
                .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default()
        };
        let (token_secret, token_secret_is_random) = match env_nonempty("DM_TOKEN_SECRET") {
            Some(secret) => (secret, false),
            None => {
                use rand::RngCore;
                let mut bytes = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut bytes);
                (hex::encode(bytes), true)
            }
        };
        let pem = |inline: &str, path: &str| {
            env_nonempty(inline)
                .map(|k| k.replace("\\n", "\n"))
                .or_else(|| env_nonempty(path).and_then(|p| std::fs::read_to_string(p).ok()))
        };
        Self {
            token_secret,
            token_secret_is_random,
            project_id: env_nonempty("DM_PROJECT_ID").unwrap_or_else(|| "dm-project".into()),
            appcheck_enforce: list("DM_APPCHECK_ENFORCE").into_iter().map(|s| s.to_lowercase()).collect(),
            appcheck_debug_tokens: list("DM_APPCHECK_DEBUG_TOKENS"),
            appcheck_ttl_seconds: parse_env("DM_APPCHECK_TTL_SECONDS", 3600u64).clamp(1800, 7 * 86400),
            devicecheck_key_pem: pem("DM_DEVICECHECK_KEY_P8", "DM_DEVICECHECK_KEY_PATH")
                .or_else(|| pem("APNS_KEY_P8", "APNS_KEY_PATH")),
            devicecheck_key_id: env_nonempty("DM_DEVICECHECK_KEY_ID").or_else(|| env_nonempty("APNS_KEY_ID")),
            devicecheck_team_id: env_nonempty("DM_DEVICECHECK_TEAM_ID").or_else(|| env_nonempty("APNS_TEAM_ID")),
            devicecheck_development: env_nonempty("DM_DEVICECHECK_DEVELOPMENT").is_some_and(|v| v == "true" || v == "1"),
            play_integrity_service_account: env_nonempty("DM_PLAY_INTEGRITY_SERVICE_ACCOUNT")
                .or_else(|| env_nonempty("DM_PLAY_INTEGRITY_SERVICE_ACCOUNT_PATH").and_then(|p| std::fs::read_to_string(p).ok())),
            auth_allow_anonymous: env_nonempty("DM_AUTH_ALLOW_ANONYMOUS").map_or(true, |v| v != "false" && v != "0"),
            auth_allow_signup: env_nonempty("DM_AUTH_ALLOW_SIGNUP").map_or(true, |v| v != "false" && v != "0"),
            auth_google_client_ids: list("DM_AUTH_GOOGLE_CLIENT_IDS"),
            auth_apple_audiences: list("DM_AUTH_APPLE_AUDIENCES"),
            auth_email_webhook: env_nonempty("DM_AUTH_EMAIL_WEBHOOK"),
            auth_action_url: env_nonempty("DM_AUTH_ACTION_URL"),
            functions_secret: env_nonempty("DM_FUNCTIONS_SECRET"),
            storage_max_bytes: parse_env::<usize>("DM_STORAGE_MAX_MB", 100).clamp(1, 5 * 1024) * 1024 * 1024,
            password_min_length: parse_env("DM_AUTH_PASSWORD_MIN_LENGTH", 6usize).clamp(6, 128),
            password_require: list("DM_AUTH_PASSWORD_REQUIRE").into_iter().map(|s| s.to_lowercase()).collect(),
            authorized_domains: {
                let mut domains: Vec<String> = list("DM_AUTH_AUTHORIZED_DOMAINS").into_iter().map(|d| d.to_lowercase()).collect();
                if domains.is_empty() {
                    domains.push("localhost".into());
                    if let Some(host) = env_nonempty("DM_AUTH_ACTION_URL").and_then(|u| crate::validate::url_host(&u)) {
                        domains.push(host);
                    }
                }
                domains
            },
        }
    }

    pub fn enforces(&self, product: &str) -> bool {
        self.appcheck_enforce.iter().any(|p| p == product || p == "all")
    }
}

fn parse_env<T: std::str::FromStr>(key: &str, default: T) -> T {
    env_nonempty(key).and_then(|v| v.parse().ok()).unwrap_or(default)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
