//! Account & device REST client for the rendezvous server.
//!
//! A small *blocking* HTTP client (built on `ureq`) that the native viewer app
//! uses to sign in, enumerate the user's devices, register **itself** to obtain a
//! signaling bearer token, and remove devices. It is deliberately UI-agnostic and
//! synchronous; the viewer app runs these calls on a background thread so the GUI
//! never blocks on the network.
//!
//! The server's shapes (see `apps/rendezvous/src/api.rs`):
//! - `POST /api/register` `{username, password}` — open account creation.
//! - `POST /api/devices` `{username, password, device_id, name, public_key, role}`
//!   → `{token, device_id}` — register/refresh a device, issuing a bearer token.
//! - `GET /api/devices` (HTTP Basic) → `[DeviceInfo]`.
//! - `DELETE /api/devices/{device_id}` (HTTP Basic).
//! - `GET /api/device` (device bearer token) → [`BoundDevice`]: the record the
//!   token is bound to (0.10.4+).
//!
//! The WebSocket signaling endpoint (`GET /ws?token=…`) lives on the same origin;
//! [`AccountClient::ws_url`] derives it from the one base URL the caller supplies.

use base64::Engine;
use serde::{Deserialize, Serialize};

/// Request body for `POST /api/quick-support/claim`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickSupportClaimRequest {
    pub code: String,
    pub hostname: String,
    pub os: String,
}

/// Response body from `POST /api/quick-support/claim`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickSupportClaimResponse {
    pub device_id: String,
    pub token: String,
    pub ws_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technician_label: Option<String>,
    /// Session expiry as Unix timestamp (seconds). Accepts either an integer
    /// Unix timestamp or a numeric/RFC-3339 string from the server.
    #[serde(deserialize_with = "deserialize_expires_at")]
    pub expires_at: i64,
}

/// Request body for `POST /api/quick-support/close`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickSupportCloseRequest {
    pub code: String,
    pub device_id: String,
}

/// Response body from unattended enrollment (`POST /api/msp/enroll` or
/// `POST /api/platform/enroll`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub device_id: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

/// Parse `expires_at` from either an integer Unix timestamp (seconds) or a
/// string (decimal seconds or simplified UTC RFC-3339 `YYYY-MM-DDTHH:MM:SSZ`).
fn deserialize_expires_at<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawExpiry {
        Int(i64),
        Str(String),
    }

    match RawExpiry::deserialize(deserializer)? {
        RawExpiry::Int(v) => Ok(v),
        RawExpiry::Str(s) => {
            let trimmed = s.trim();
            if let Ok(v) = trimmed.parse::<i64>() {
                return Ok(v);
            }
            parse_rfc3339_utc(trimmed).ok_or_else(|| {
                serde::de::Error::custom(format!("invalid expires_at timestamp: {trimmed:?}"))
            })
        }
    }
}

/// Minimal UTC RFC-3339 parser (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) → Unix seconds,
/// avoiding any extra crate dependency.
fn parse_rfc3339_utc(s: &str) -> Option<i64> {
    let s = s.strip_suffix('Z').or_else(|| s.strip_suffix('z'))?;
    let (date, time) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time_no_frac = time.split('.').next()?;
    let mut t = time_no_frac.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let min: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// One of the authenticated user's registered devices, as returned by
/// `GET /api/devices`. Mirrors the server's `DeviceRow` JSON.
#[derive(Clone, Debug, Deserialize)]
pub struct DeviceInfo {
    /// Stable device id (public-key fingerprint prefix).
    pub device_id: String,
    /// Human-friendly name chosen at registration.
    pub name: String,
    /// The device identity public key (hex), stored for TOFU display.
    pub public_key: String,
    /// `"host"`, `"viewer"`, or `"both"`.
    pub role: String,
    /// Account/device creation time (unix seconds).
    pub created_at: i64,
    /// Last time the device authenticated to signaling (unix seconds), if ever.
    #[serde(default)]
    pub last_seen: Option<i64>,
    /// Whether the record is bound to an identity key (its `device_id` is the
    /// fingerprint of `public_key`), so a host can prove it is this device.
    /// `None` from a rendezvous older than 0.10.4.
    #[serde(default)]
    pub key_bound: Option<bool>,
}

/// The device record a device bearer token is bound to (`GET /api/device`).
#[derive(Clone, Debug, Deserialize)]
pub struct BoundDevice {
    /// The record's device id: the id this token signs the device in as.
    pub device_id: String,
    /// The record's display name.
    pub name: String,
    /// `"host"`, `"viewer"`, or `"both"`.
    pub role: String,
    /// Whether the record is bound to an identity key (see [`DeviceInfo::key_bound`]).
    pub key_bound: bool,
}

impl DeviceInfo {
    /// Whether this device can act as a host (i.e. is connectable *to*).
    pub fn is_connectable(&self) -> bool {
        matches!(self.role.as_str(), "host" | "both")
    }
}

/// The `/api/ice` response: ICE servers the rendezvous minted for a device.
#[derive(Deserialize)]
struct IceConfig {
    #[serde(default)]
    ice_servers: Vec<rmd_transport::IceServer>,
}

/// Derive the REST origin (`http(s)://…`) from a `ws(s)://…/ws` signaling URL,
/// so a host/viewer that only knows `RMD_RENDEZVOUS_URL` can reach `/api/ice`.
pub fn rest_base_from_ws(ws_url: &str) -> String {
    let s = ws_url.trim_end_matches('/');
    let s = s.strip_suffix("/ws").unwrap_or(s);
    if let Some(rest) = s.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = s.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        s.to_string()
    }
}

/// Blocking client for the rendezvous account/device REST API.
///
/// Cheap to [`Clone`] (an `Agent` is a reference-counted connection pool), so it
/// can be handed to a worker thread per request.
#[derive(Clone)]
pub struct AccountClient {
    /// REST origin with any trailing slash trimmed, e.g. `https://host:8443`.
    base: String,
    agent: ureq::Agent,
}

impl AccountClient {
    /// Build a client for a rendezvous server at `base_url`
    /// (e.g. `https://app.reachmy.dev`). The scheme is preserved; a
    /// trailing slash, if present, is trimmed.
    pub fn new(base_url: &str) -> Self {
        Self {
            base: base_url.trim_end_matches('/').to_string(),
            // TLS: the app's client config (X25519MLKEM768 offered first; tls.rs).
            agent: ureq::AgentBuilder::new()
                .tls_config(crate::tls::client_config())
                .timeout_connect(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(20))
                .build(),
        }
    }

    /// The REST base origin (no trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Derive the signaling WebSocket URL (`ws(s)://…/ws`) from the REST base.
    ///
    /// `https` maps to `wss` and `http` to `ws`; any other scheme is passed
    /// through unchanged (with `/ws` appended).
    pub fn ws_url(&self) -> String {
        let ws_base = if let Some(rest) = self.base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.base.clone()
        };
        format!("{ws_base}/ws")
    }

    /// Create a new account. Fails if registration is closed or the name is taken.
    pub fn register(&self, user: &str, pass: &str) -> anyhow::Result<()> {
        let url = format!("{}/api/register", self.base);
        run(self
            .agent
            .post(&url)
            .send_json(ureq::json!({ "username": user, "password": pass })))?;
        Ok(())
    }

    /// Fetch ICE servers (STUN + TURN with ephemeral credentials) minted by the
    /// rendezvous for this device `token` (`GET /api/ice`). Returns an empty list
    /// if the deployment advertises none; errors only on transport/HTTP failure.
    ///
    /// The token travels in `Authorization: Bearer`, never the query string, so
    /// the long-lived credential can't land in proxy / access logs (H3). The
    /// server also still accepts the deprecated `?token=` form for older clients.
    pub fn ice_servers(&self, token: &str) -> anyhow::Result<Vec<rmd_transport::IceServer>> {
        let url = format!("{}/api/ice", self.base);
        let resp = run(self
            .agent
            .get(&url)
            .set("Authorization", &bearer_auth(token))
            .call())?;
        Ok(resp.into_json::<IceConfig>()?.ice_servers)
    }

    /// Mint a one-time WebSocket ticket (`GET /api/ws-ticket`, bearer-authenticated)
    /// so the signaling connection can be opened with `?ticket=` and the long-lived
    /// device token never rides in a URL (proxy / CDN access logs, request spans;
    /// L1). Single use, short-lived: mint one per connection attempt.
    pub fn ws_ticket(&self, token: &str) -> anyhow::Result<String> {
        #[derive(Deserialize)]
        struct Resp {
            ticket: String,
        }
        let url = format!("{}/api/ws-ticket", self.base);
        let resp = run(self
            .agent
            .get(&url)
            .set("Authorization", &bearer_auth(token))
            .call())?;
        let t = resp.into_json::<Resp>()?.ticket;
        anyhow::ensure!(!t.is_empty(), "empty ws ticket");
        Ok(t)
    }

    /// Re-mint this device's signaling bearer token by proving possession of its
    /// identity key (`POST /api/token/refresh`) — no account password. Lets a
    /// long-running host recover on its own when its token expires or is rotated
    /// server-side, instead of 401-looping until a human runs `rmdd set token`.
    ///
    /// `now_unix` is the current wall-clock time in seconds (the server bounds how
    /// far it may be from its own clock, to limit replay).
    pub fn refresh_token(
        &self,
        identity: &crate::identity::DeviceIdentity,
        now_unix: i64,
    ) -> anyhow::Result<String> {
        let public_key = identity.public_key_bytes();
        let signature = identity.sign(&crate::identity::token_refresh_message(
            &public_key,
            now_unix,
        ));
        let url = format!("{}/api/token/refresh", self.base);
        let resp = run(self.agent.post(&url).send_json(ureq::json!({
            "device_id": identity.device_id(),
            "public_key": hex::encode(public_key),
            "timestamp": now_unix,
            "signature": hex::encode(signature),
        })))?;
        #[derive(Deserialize)]
        struct TokenResp {
            token: String,
        }
        Ok(resp.into_json::<TokenResp>()?.token)
    }

    /// The device record `token` is bound to (`GET /api/device`), i.e. the
    /// `device_id` the rendezvous signs this device in as. A host compares it
    /// with its identity's `device_id`: viewers refuse a host that cannot prove
    /// the id they dialed. `Ok(None)` when the rendezvous predates the endpoint
    /// (0.10.3 and older); an error for a rejected token or a transport failure.
    pub fn token_device(&self, token: &str) -> anyhow::Result<Option<BoundDevice>> {
        let url = format!("{}/api/device", self.base);
        match self
            .agent
            .get(&url)
            .set("Authorization", &bearer_auth(token))
            .call()
        {
            Err(ureq::Error::Status(404, _)) => Ok(None),
            other => Ok(Some(run(other)?.into_json::<BoundDevice>()?)),
        }
    }

    /// List the user's registered devices (HTTP Basic auth).
    pub fn list_devices(&self, user: &str, pass: &str) -> anyhow::Result<Vec<DeviceInfo>> {
        let url = format!("{}/api/devices", self.base);
        let resp = run(self
            .agent
            .get(&url)
            .set("Authorization", &basic_auth(user, pass))
            .call())?;
        Ok(resp.into_json::<Vec<DeviceInfo>>()?)
    }

    /// Register (or refresh) a device under this account and return its freshly
    /// issued signaling bearer **token**. `role` is `"host"`, `"viewer"`, or
    /// `"both"`.
    pub fn register_device(
        &self,
        user: &str,
        pass: &str,
        device_id: &str,
        name: &str,
        public_key: &str,
        role: &str,
    ) -> anyhow::Result<String> {
        let url = format!("{}/api/devices", self.base);
        let resp = run(self.agent.post(&url).send_json(ureq::json!({
            "username": user,
            "password": pass,
            "device_id": device_id,
            "name": name,
            "public_key": public_key,
            "role": role,
        })))?;
        #[derive(Deserialize)]
        struct TokenResp {
            token: String,
        }
        Ok(resp.into_json::<TokenResp>()?.token)
    }

    /// Delete a device from the account (HTTP Basic auth).
    pub fn delete_device(&self, user: &str, pass: &str, device_id: &str) -> anyhow::Result<()> {
        let url = format!("{}/api/devices/{device_id}", self.base);
        run(self
            .agent
            .delete(&url)
            .set("Authorization", &basic_auth(user, pass))
            .call())?;
        Ok(())
    }

    /// Claim an ad-hoc 6-digit Quick Support session (`POST /api/quick-support/claim`).
    pub fn claim_quick_support(
        &self,
        req: &QuickSupportClaimRequest,
    ) -> anyhow::Result<QuickSupportClaimResponse> {
        let url = format!("{}/api/quick-support/claim", self.base);
        let resp = run(self.agent.post(&url).send_json(serde_json::to_value(req)?))?;
        Ok(resp.into_json::<QuickSupportClaimResponse>()?)
    }

    /// Close an ad-hoc 6-digit Quick Support session (`POST /api/quick-support/close`)
    /// so the server deletes the ephemeral device and closes the audit record.
    pub fn close_quick_support(
        &self,
        token: &str,
        req: &QuickSupportCloseRequest,
    ) -> anyhow::Result<()> {
        let url = format!("{}/api/quick-support/close", self.base);
        run(self
            .agent
            .post(&url)
            .set("Authorization", &bearer_auth(token))
            .send_json(serde_json::to_value(req)?))?;
        Ok(())
    }

    /// Unattended MSP per-folder enrollment (`POST /api/msp/enroll`).
    pub fn enroll_msp(
        &self,
        enroll_token: &str,
        name: &str,
        pubkey: &str,
    ) -> anyhow::Result<EnrollResponse> {
        let url = format!("{}/api/msp/enroll", self.base);
        let resp = run(self.agent.post(&url).send_json(ureq::json!({
            "enroll_token": enroll_token,
            "name": name,
            "pubkey": pubkey,
        })))?;
        Ok(resp.into_json::<EnrollResponse>()?)
    }

    /// Unattended OEM/Platform enrollment (`POST /api/platform/enroll`).
    pub fn enroll_platform(
        &self,
        provisioning_token: &str,
        name: &str,
        pubkey: &str,
    ) -> anyhow::Result<EnrollResponse> {
        let url = format!("{}/api/platform/enroll", self.base);
        let resp = run(self.agent.post(&url).send_json(ureq::json!({
            "provisioning_token": provisioning_token,
            "name": name,
            "pubkey": pubkey,
        })))?;
        Ok(resp.into_json::<EnrollResponse>()?)
    }
}

/// Build an HTTP Basic `Authorization` header value from credentials.
fn basic_auth(user: &str, pass: &str) -> String {
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {token}")
}

/// Build a `Bearer` `Authorization` header value from a device token.
fn bearer_auth(token: &str) -> String {
    format!("Bearer {token}")
}

/// Turn a `ureq` result into an `anyhow` one, surfacing HTTP error status codes
/// and the server's error body as a readable message (instead of a bare status).
fn run(result: Result<ureq::Response, ureq::Error>) -> anyhow::Result<ureq::Response> {
    match result {
        Ok(resp) => Ok(resp),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            let detail = extract_error(&body);
            anyhow::bail!("server returned HTTP {code}: {detail}")
        }
        Err(ureq::Error::Transport(t)) => {
            anyhow::bail!("could not reach server: {t}")
        }
    }
}

/// Best-effort pull of a human message out of the server's JSON error body,
/// falling back to the raw (trimmed) text.
fn extract_error(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        for key in ["error", "message", "detail"] {
            if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
                return s.to_string();
            }
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "(no details)".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_url_maps_scheme() {
        assert_eq!(
            AccountClient::new("https://host.example").ws_url(),
            "wss://host.example/ws"
        );
        assert_eq!(
            AccountClient::new("http://127.0.0.1:8080/").ws_url(),
            "ws://127.0.0.1:8080/ws"
        );
    }

    #[test]
    fn base_url_trims_trailing_slash() {
        assert_eq!(
            AccountClient::new("https://host/").base_url(),
            "https://host"
        );
    }

    #[test]
    fn basic_auth_encodes_credentials() {
        // "user:pass" -> base64
        assert_eq!(basic_auth("user", "pass"), "Basic dXNlcjpwYXNz");
    }

    #[test]
    fn bearer_auth_formats_header() {
        assert_eq!(bearer_auth("abc123"), "Bearer abc123");
    }

    #[test]
    fn connectable_roles() {
        let mk = |role: &str| DeviceInfo {
            device_id: "d".into(),
            name: "n".into(),
            public_key: "k".into(),
            role: role.into(),
            created_at: 0,
            last_seen: None,
            key_bound: None,
        };
        assert!(mk("host").is_connectable());
        assert!(mk("both").is_connectable());
        assert!(!mk("viewer").is_connectable());
    }

    #[test]
    fn rfc3339_utc_parser_handles_epoch_and_modern_dates() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T12:34:56.789Z"),
            Some(1_709_210_096)
        );
        assert_eq!(parse_rfc3339_utc("not-a-timestamp"), None);
    }
}
