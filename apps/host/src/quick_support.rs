//! Ephemeral 6-digit ad-hoc Quick Support host mode (`rmdd --quick-support <CODE>`).
//!
//! Designed for break-fix / helpdesk sessions where an end user runs a one-time
//! command with a 6-digit code given by a technician:
//!
//! - Validates the code strictly (6 ASCII digits, optional single `-` or space).
//! - Displays an explicit on-screen consent banner and requires the user to
//!   confirm (`yes` / `y`) on stdin unless `--yes` is passed (for automated tests).
//! - Claims the session via `POST <server>/api/quick-support/claim`.
//! - Runs a **single** ephemeral host session in memory: NEVER writes to
//!   `SettingsStore`, NEVER installs any background service, NEVER stores the
//!   token on disk.
//! - Exits cleanly as soon as the viewer disconnects, `expires_at` is reached, or
//!   Ctrl-C / SIGTERM arrives, and sends best-effort
//!   `POST <server>/api/quick-support/close` so the server tears down the
//!   ephemeral device and closes the audit record.

use rmd_session::rendezvous::RendezvousClient;
use rmd_session::{
    AccountClient, DeviceIdentity, HostConfig, HostStatus, QuickSupportClaimRequest,
    QuickSupportCloseRequest, run_host_until,
};
use rmd_transport::IceServer;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

/// Default Quick Support coordinator server URL.
pub(crate) const DEFAULT_QUICK_SUPPORT_URL: &str = "https://reachmy.dev";

/// Parsed `--quick-support` CLI options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuickSupportArgs {
    /// Normalized 6-digit ASCII code (e.g. `"123456"`).
    pub code: String,
    /// Target coordinator server base URL (e.g. `"https://reachmy.dev"`).
    pub server: String,
    /// Display name sent as `hostname` during claim.
    pub name: String,
    /// Skip interactive consent prompt (for scripted/automated tests ONLY).
    pub yes: bool,
}

/// Whether the CLI argument list invokes `--quick-support` mode.
pub(crate) fn is_quick_support_invocation(args: &[String]) -> bool {
    args.iter()
        .any(|a| a == "--quick-support" || a.starts_with("--quick-support="))
}

/// Strictly validate and normalize a 6-digit Quick Support code.
///
/// Allows an optional single internal hyphen or space (e.g. `123-456` or
/// `123 456` → `123456`), trims surrounding ASCII spaces, and rejects anything
/// other than exactly 6 ASCII digits (`000000..=999999`).
pub(crate) fn normalize_code(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        anyhow::bail!("quick-support code must be exactly 6 digits (e.g. 123456 or 123-456)");
    }
    let bytes = trimmed.as_bytes();
    let mut sep_count = 0usize;
    let mut digits = String::with_capacity(6);
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            digits.push(b as char);
        } else if (b == b'-' || b == b' ') && sep_count == 0 && i > 0 && i + 1 < bytes.len() {
            sep_count += 1;
        } else {
            anyhow::bail!(
                "invalid quick-support code: expected exactly 6 ASCII digits \
                 (optional single '-' or space separator, e.g. 123-456)"
            );
        }
    }
    if digits.len() != 6 {
        anyhow::bail!(
            "invalid quick-support code: expected exactly 6 digits, got {}",
            digits.len()
        );
    }
    Ok(digits)
}

/// Format a 6-digit normalized code for human display (`123456` → `123-456`).
pub(crate) fn format_code_display(code: &str) -> String {
    if code.len() == 6 {
        format!("{}-{}", &code[..3], &code[3..])
    } else {
        code.to_string()
    }
}

/// Normalize a server URL into an HTTP(S) REST base (no trailing slash).
pub(crate) fn normalize_server_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        anyhow::bail!("--server URL must not be empty");
    }
    let base = rmd_session::account::rest_base_from_ws(trimmed);
    if !base.starts_with("https://") && !base.starts_with("http://") {
        anyhow::bail!("--server URL must start with https:// or http:// (got '{raw}')");
    }
    Ok(base)
}

/// Parse `--quick-support` arguments using an explicit environment/hostname
/// fallback (kept pure for unit testing).
pub(crate) fn parse_args_with(
    args: &[String],
    env_server: Option<&str>,
    default_hostname: &str,
) -> anyhow::Result<QuickSupportArgs> {
    let mut raw_code: Option<String> = None;
    let mut server: Option<String> = None;
    let mut name: Option<String> = None;
    let mut yes = false;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if let Some(val) = arg.strip_prefix("--quick-support=") {
            raw_code = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--server=") {
            server = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--name=") {
            let trimmed = val.trim();
            anyhow::ensure!(!trimmed.is_empty(), "--name needs a non-empty value");
            name = Some(trimmed.to_string());
        } else {
            match arg.as_str() {
                "--quick-support" => {
                    let val = it.next().ok_or_else(|| {
                        anyhow::anyhow!("--quick-support requires a 6-digit code")
                    })?;
                    raw_code = Some(val.clone());
                }
                "--server" => {
                    let val = it
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("--server requires a URL"))?;
                    server = Some(val.clone());
                }
                "--name" => {
                    let val = it
                        .next()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("--name needs a value"))?;
                    name = Some(val.to_string());
                }
                "--yes" => yes = true,
                other => anyhow::bail!(
                    "unknown argument '{other}' (usage: rtci-accessd --quick-support <6-DIGIT-CODE> \
                     [--server <URL>] [--name <DISPLAY_NAME>] [--yes])"
                ),
            }
        }
    }

    let code = normalize_code(
        raw_code
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--quick-support requires a 6-digit code"))?,
    )?;
    let server_raw = server
        .or_else(|| {
            env_server
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| DEFAULT_QUICK_SUPPORT_URL.to_string());
    let server = normalize_server_url(&server_raw)?;
    let name = name
        .or_else(|| {
            let h = default_hostname.trim();
            (!h.is_empty()).then(|| h.to_string())
        })
        .unwrap_or_else(|| "rmd-quick-support".to_string());

    Ok(QuickSupportArgs {
        code,
        server,
        name,
        yes,
    })
}

/// Resolve this machine's hostname for the default `--name`.
fn detect_hostname() -> String {
    if let Ok(out) = std::process::Command::new("hostname").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rmd-quick-support".to_string())
}

/// Print the explicit on-screen consent banner and require `yes` or `y` on `reader`.
pub(crate) fn confirm_consent_with_io<R: BufRead, W: Write>(
    code: &str,
    server: &str,
    device_name: &str,
    reader: &mut R,
    writer: &mut W,
) -> anyhow::Result<bool> {
    let pretty = format_code_display(code);
    writeln!(
        writer,
        "============================================================"
    )?;
    writeln!(writer, "  RTCI Access — Quick Support Session Consent")?;
    writeln!(
        writer,
        "============================================================"
    )?;
    writeln!(writer, "  Support code : {pretty} ({code})")?;
    writeln!(writer, "  Server       : {server}")?;
    writeln!(writer, "  Device name  : {device_name}")?;
    writeln!(writer)?;
    writeln!(
        writer,
        "  WARNING: This grants temporary remote view & control of this screen"
    )?;
    writeln!(
        writer,
        "  for a single support session. No persistent service will be installed."
    )?;
    writeln!(
        writer,
        "============================================================"
    )?;
    write!(
        writer,
        "Type 'yes' (or 'y') to allow this support session: "
    )?;
    writer.flush()?;

    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Ok(false);
    }
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Best-effort close guard: ensures `POST <server>/api/quick-support/close` is
/// sent at most once on normal disconnect, expiry, Ctrl-C, or early error.
struct CloseGuard {
    server: String,
    code: String,
    device_id: String,
    token: Zeroizing<String>,
    closed: AtomicBool,
}

impl CloseGuard {
    fn new(server: String, code: String, device_id: String, token: Zeroizing<String>) -> Self {
        Self {
            server,
            code,
            device_id,
            token,
            closed: AtomicBool::new(false),
        }
    }

    fn close_now(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let client = AccountClient::new(&self.server);
        let req = QuickSupportCloseRequest {
            code: self.code.clone(),
            device_id: self.device_id.clone(),
        };
        match client.close_quick_support(&self.token, &req) {
            Ok(()) => {
                tracing::info!(
                    device_id = %self.device_id,
                    "closed ephemeral quick-support session on server"
                );
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    device_id = %self.device_id,
                    "best-effort quick-support close failed"
                );
            }
        }
    }
}

impl Drop for CloseGuard {
    fn drop(&mut self) {
        self.close_now();
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Spawn a signal handler thread that flips `stop` on Ctrl-C / SIGTERM so the
/// host loop exits cleanly and runs the close + TURN-release cleanup.
fn install_quick_support_signal_handler(stop: Arc<AtomicBool>) {
    let _ = std::thread::Builder::new()
        .name("rmd-qs-signal".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{SignalKind, signal};
                    let term = signal(SignalKind::terminate());
                    let int = signal(SignalKind::interrupt());
                    match (term, int) {
                        (Ok(mut t), Ok(mut i)) => {
                            tokio::select! {
                                _ = t.recv() => tracing::info!("quick-support: received SIGTERM"),
                                _ = i.recv() => tracing::info!("quick-support: received SIGINT"),
                            }
                        }
                        _ => {
                            let _ = tokio::signal::ctrl_c().await;
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = tokio::signal::ctrl_c().await;
                }
                stop.store(true, Ordering::SeqCst);
            });
        });
}

/// Spawn a lightweight thread that flips `stop` once `expires_at` is reached.
fn spawn_expiry_watcher(expires_at: i64, stop: Arc<AtomicBool>) {
    if expires_at <= 0 {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("rmd-qs-expiry".into())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let now = now_unix();
                if now >= expires_at {
                    tracing::info!(expires_at, "quick-support session expired; ending session");
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                let remaining = (expires_at - now) as u64;
                std::thread::sleep(Duration::from_secs(remaining.min(1)));
            }
        });
}

/// Fetch ICE servers once (best-effort) using the ephemeral token. Never writes
/// anything to disk and never attempts a persistent token refresh.
fn fetch_ephemeral_ice(ws_url: &str, rest_url: Option<&str>, token: &str) -> Vec<IceServer> {
    let mut servers: Vec<IceServer> = std::env::var("RMD_ICE")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim())
                .filter(|x| !x.is_empty())
                .map(|u| IceServer::urls(vec![u.to_string()]))
                .collect()
        })
        .unwrap_or_default();

    let rest_base = rest_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| rmd_session::account::rest_base_from_ws(ws_url));
    let client = AccountClient::new(&rest_base);
    match client.ice_servers(token) {
        Ok(mut list) if !list.is_empty() => {
            tracing::info!(
                count = list.len(),
                "fetched ICE servers for quick-support session"
            );
            servers.append(&mut list);
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                error = %e,
                "could not fetch ICE servers for quick-support session; continuing with direct/manual ICE"
            );
        }
    }
    servers
}

/// Entry point for `rtci-accessd --quick-support <CODE> ...`.
pub(crate) fn run(args: &[String]) -> anyhow::Result<()> {
    let env_server = std::env::var("RMD_QUICK_SUPPORT_URL").ok();
    let hostname = detect_hostname();
    let opts = parse_args_with(args, env_server.as_deref(), &hostname)?;

    if !opts.yes {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut stderr = std::io::stderr();
        let accepted = confirm_consent_with_io(
            &opts.code,
            &opts.server,
            &opts.name,
            &mut reader,
            &mut stderr,
        )?;
        if !accepted {
            println!("Quick Support session declined. No connection was made.");
            return Ok(());
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let claim_client = AccountClient::new(&opts.server);
    let claim_req = QuickSupportClaimRequest {
        code: opts.code.clone(),
        hostname: opts.name.clone(),
        os: std::env::consts::OS.to_string(),
    };
    let claim = claim_client.claim_quick_support(&claim_req)?;
    let token = Zeroizing::new(claim.token.clone());

    if let Some(label) = claim
        .technician_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        println!("Technician: {label}");
    }
    println!(
        "Quick Support session claimed (ephemeral device {}). Waiting for technician to connect…",
        claim.device_id
    );
    println!("Press Ctrl-C at any time to end the session immediately.");

    // Ensure best-effort server cleanup even if startup fails after claiming.
    let close_guard = CloseGuard::new(
        opts.server.clone(),
        opts.code.clone(),
        claim.device_id.clone(),
        token.clone(),
    );

    if claim.expires_at > 0 && now_unix() >= claim.expires_at {
        anyhow::bail!("quick-support session is already expired");
    }

    // Ephemeral in-memory Ed25519 identity only — NEVER touches disk or SettingsStore.
    let ephemeral_identity = Arc::new(DeviceIdentity::generate()?);
    let ice = fetch_ephemeral_ice(&claim.ws_url, claim.rest_url.as_deref(), &token);

    let cfg = HostConfig {
        display_index: crate::env_or("RMD_DISPLAY", 0),
        width: crate::env_or("RMD_WIDTH", 1920),
        height: crate::env_or("RMD_HEIGHT", 1080),
        fps: crate::env_or("RMD_FPS", 60),
        bitrate_bps: crate::env_or("RMD_BITRATE", 8_000_000),
        device_name: opts.name.clone(),
        ice_servers: ice,
        bind_addr: std::env::var("RMD_BIND").unwrap_or_else(|_| "0.0.0.0:0".to_string()),
        enable_audio: std::env::var("RMD_AUDIO").is_ok(),
        video_codec: crate::video_codec_from_env(),
        // Single-session user-consented Quick Support: the ephemeral device is
        // scoped to the technician who minted the 6-digit code.
        require_authorization: false,
        authorized_device_ids: Vec::new(),
        identity: Some(ephemeral_identity),
        connect_password: None,
        screencast_restore_token: None,
        capture_source: rtci_capture::CaptureSource::Monitor,
    };

    let stop = Arc::new(AtomicBool::new(false));
    install_quick_support_signal_handler(stop.clone());
    spawn_expiry_watcher(claim.expires_at, stop.clone());

    // Pass `session_active = None` and `refresh_token = None` so the signaling
    // client never self-restarts or writes to disk.
    let signaling = Box::new(RendezvousClient::connect(
        &claim.ws_url,
        &token,
        None,
        None,
        None,
    )?);

    let stop_on_end = stop.clone();
    let seen_active = Arc::new(AtomicBool::new(false));
    let res = run_host_until(cfg, signaling, stop, move |status| match status {
        HostStatus::Waiting => {}
        HostStatus::Active => {
            seen_active.store(true, Ordering::SeqCst);
            println!("Technician connected — remote support session is LIVE.");
        }
        HostStatus::Ended => {
            if seen_active.load(Ordering::SeqCst) {
                println!("Technician disconnected — ending Quick Support session.");
                stop_on_end.store(true, Ordering::SeqCst);
            }
        }
    });

    close_guard.close_now();
    rmd_transport::release_turn_allocations(rmd_session::rendezvous::TURN_RELEASE_BEFORE_EXIT);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmd_session::QuickSupportClaimResponse;
    use std::io::{BufReader, Read};
    use std::net::TcpListener;

    #[test]
    fn normalize_code_accepts_valid_six_digit_forms() {
        assert_eq!(normalize_code("123456").unwrap(), "123456");
        assert_eq!(normalize_code("000000").unwrap(), "000000");
        assert_eq!(normalize_code("999999").unwrap(), "999999");
        assert_eq!(normalize_code("123-456").unwrap(), "123456");
        assert_eq!(normalize_code("123 456").unwrap(), "123456");
        assert_eq!(normalize_code(" 123-456 ").unwrap(), "123456");
        assert_eq!(format_code_display("123456"), "123-456");
    }

    #[test]
    fn normalize_code_rejects_invalid_and_injection_inputs() {
        for bad in [
            "",
            "   ",
            "12345",
            "1234567",
            "12345a",
            "abcdef",
            "-123456",
            "123456-",
            "12--3456",
            "12-34-56",
            "12 34 56",
            "123-45 6",
            "123\n456",
            "123\t456",
            "../123456",
            "123456/..",
            "123456; DROP TABLE sessions;--",
            "123456' OR '1'='1",
            "١٢٣٤٥٦", // Arabic-Indic Unicode digits (not ASCII)
        ] {
            assert!(
                normalize_code(bad).is_err(),
                "expected invalid code to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_args_supports_flags_env_fallback_and_rejects_bad_flags() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

        let a = parse_args_with(&s(&["--quick-support", "123-456"]), None, "workstation").unwrap();
        assert_eq!(a.code, "123456");
        assert_eq!(a.server, DEFAULT_QUICK_SUPPORT_URL);
        assert_eq!(a.name, "workstation");
        assert!(!a.yes);

        let b = parse_args_with(
            &s(&[
                "--quick-support",
                "654 321",
                "--name",
                "Alice Laptop",
                "--yes",
            ]),
            Some("https://support.example.com/"),
            "fallback",
        )
        .unwrap();
        assert_eq!(b.code, "654321");
        assert_eq!(b.server, "https://support.example.com");
        assert_eq!(b.name, "Alice Laptop");
        assert!(b.yes);

        let c = parse_args_with(
            &s(&[
                "--server",
                "wss://relay.example.com/ws",
                "--quick-support=000042",
            ]),
            Some("https://ignored.example.com"),
            "host1",
        )
        .unwrap();
        assert_eq!(c.code, "000042");
        assert_eq!(c.server, "https://relay.example.com");

        assert!(parse_args_with(&s(&["--quick-support"]), None, "h").is_err());
        assert!(parse_args_with(&s(&["--quick-support", "bad"]), None, "h").is_err());
        assert!(parse_args_with(&s(&["--quick-support", "123456", "--bogus"]), None, "h").is_err());
        assert!(
            parse_args_with(
                &s(&["--quick-support", "123456", "--server", "ftp://bad"]),
                None,
                "h"
            )
            .is_err()
        );
    }

    #[test]
    fn consent_banner_requires_explicit_yes_and_shows_warning() {
        let mut out = Vec::new();
        let mut yes_in = std::io::Cursor::new(b"yes\n");
        assert!(
            confirm_consent_with_io(
                "123456",
                "https://reachmy.dev",
                "Alice-Mac",
                &mut yes_in,
                &mut out
            )
            .unwrap()
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("123-456"));
        assert!(text.contains("https://reachmy.dev"));
        assert!(text.contains("No persistent service will be installed"));

        let mut out = Vec::new();
        let mut y_in = std::io::Cursor::new(b"Y\n");
        assert!(
            confirm_consent_with_io("123456", "https://reachmy.dev", "h", &mut y_in, &mut out)
                .unwrap()
        );

        for declined in [b"no\n".as_slice(), b"\n", b"maybe\n", b""] {
            let mut out = Vec::new();
            let mut r = std::io::Cursor::new(declined);
            assert!(
                !confirm_consent_with_io("123456", "https://reachmy.dev", "h", &mut r, &mut out)
                    .unwrap()
            );
        }
    }

    #[test]
    fn claim_and_close_json_serde_roundtrip() {
        let req = QuickSupportClaimRequest {
            code: "123456".into(),
            hostname: "workstation".into(),
            os: "macos".into(),
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(v["code"], "123456");
        assert_eq!(v["hostname"], "workstation");
        assert_eq!(v["os"], "macos");

        let resp_json = r#"{
            "device_id": "qs-dev-01",
            "token": "ephemeral-tok",
            "ws_url": "wss://reachmy.dev/ws",
            "rest_url": "https://reachmy.dev",
            "technician_label": "Jane (Helpdesk)",
            "expires_at": 1800000000
        }"#;
        let resp: QuickSupportClaimResponse = serde_json::from_str(resp_json).unwrap();
        assert_eq!(resp.device_id, "qs-dev-01");
        assert_eq!(resp.token, "ephemeral-tok");
        assert_eq!(resp.ws_url, "wss://reachmy.dev/ws");
        assert_eq!(resp.rest_url.as_deref(), Some("https://reachmy.dev"));
        assert_eq!(resp.technician_label.as_deref(), Some("Jane (Helpdesk)"));
        assert_eq!(resp.expires_at, 1_800_000_000);

        // RFC-3339 string expiry and omitted optional fields also deserialize cleanly.
        let minimal_json = r#"{
            "device_id": "qs-dev-02",
            "token": "tok2",
            "ws_url": "wss://reachmy.dev/ws",
            "expires_at": "2026-12-28T12:00:00Z"
        }"#;
        let min_resp: QuickSupportClaimResponse = serde_json::from_str(minimal_json).unwrap();
        assert_eq!(min_resp.rest_url, None);
        assert_eq!(min_resp.technician_label, None);
        assert!(min_resp.expires_at > 1_700_000_000);

        let close_req = QuickSupportCloseRequest {
            code: "123456".into(),
            device_id: "qs-dev-01".into(),
        };
        let cv = serde_json::to_value(&close_req).unwrap();
        assert_eq!(cv["code"], "123456");
        assert_eq!(cv["device_id"], "qs-dev-01");
    }

    /// Read one HTTP/1.1 request (request line, headers, exact Content-Length body)
    /// from an in-process mock TcpListener stream.
    fn read_http_request(stream: &mut std::net::TcpStream) -> (String, String, String) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut headers = String::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
            headers.push_str(&line);
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        (
            req_line.trim().to_string(),
            headers,
            String::from_utf8(body).unwrap(),
        )
    }

    #[test]
    fn http_mock_claim_and_close_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_thread = std::thread::spawn(move || {
            // 1. Expect POST /api/quick-support/claim
            let (mut s1, _) = listener.accept().unwrap();
            let (req_line1, _hdrs1, body1) = read_http_request(&mut s1);
            assert_eq!(req_line1, "POST /api/quick-support/claim HTTP/1.1");
            let parsed1: serde_json::Value = serde_json::from_str(&body1).unwrap();
            assert_eq!(parsed1["code"], "123456");
            assert_eq!(parsed1["hostname"], "qa-box");
            assert_eq!(parsed1["os"], std::env::consts::OS);
            let resp_body = r#"{"device_id":"ephem-42","token":"qs-secret-tok","ws_url":"ws://127.0.0.1:9999/ws","technician_label":"Ops Desk","expires_at":1893456000}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            s1.write_all(resp1.as_bytes()).unwrap();
            s1.flush().unwrap();

            // 2. Expect POST /api/quick-support/close with Bearer token
            let (mut s2, _) = listener.accept().unwrap();
            let (req_line2, hdrs2, body2) = read_http_request(&mut s2);
            assert_eq!(req_line2, "POST /api/quick-support/close HTTP/1.1");
            assert!(
                hdrs2
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("authorization: bearer qs-secret-tok")),
                "missing bearer auth header: {hdrs2}"
            );
            let parsed2: serde_json::Value = serde_json::from_str(&body2).unwrap();
            assert_eq!(parsed2["code"], "123456");
            assert_eq!(parsed2["device_id"], "ephem-42");
            let resp2 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            s2.write_all(resp2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let client = AccountClient::new(&format!("http://{addr}"));
        let claimed = client
            .claim_quick_support(&QuickSupportClaimRequest {
                code: "123456".into(),
                hostname: "qa-box".into(),
                os: std::env::consts::OS.into(),
            })
            .unwrap();
        assert_eq!(claimed.device_id, "ephem-42");
        assert_eq!(claimed.token, "qs-secret-tok");
        assert_eq!(claimed.technician_label.as_deref(), Some("Ops Desk"));
        assert_eq!(claimed.expires_at, 1_893_456_000);

        client
            .close_quick_support(
                &claimed.token,
                &QuickSupportCloseRequest {
                    code: "123456".into(),
                    device_id: claimed.device_id.clone(),
                },
            )
            .unwrap();

        server_thread.join().unwrap();
    }
}
