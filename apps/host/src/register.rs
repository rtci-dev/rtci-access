//! Host self-enrolment (`rmdd register`) and the startup check that the device
//! token signs this host in under its own identity.
//!
//! A viewer dials a host by its rendezvous `device_id` and refuses the session
//! unless the host proves, over the DTLS session, the key whose fingerprint is
//! that id (`rmd_protocol::proof::judge_host_ack`). A host is reachable under the
//! id of the record its bearer token is bound to, so that record must be the one
//! registered with the host's own identity key. The web console's "Register a
//! host" before 0.10.4 minted a record with a random id and no key and handed out
//! its token; a host running with such a token is listed under an id no host can
//! prove, and every 0.10.x viewer refuses it.
//!
//! `rmdd register` fixes that from the host: it asks for the rendezvous account's
//! username and password on the terminal (never stored, never logged, never taken
//! from argv or the environment), registers this host's identity (`device_id` +
//! public key, role `host`), stores the issued token, and offers to remove the
//! entry the old token pointed at.

use rmd_session::settings::{self as sset, SettingsStore};
use rmd_session::{AccountClient, BoundDevice, DeviceIdentity};
use zeroize::Zeroizing;

/// How the record a token is bound to relates to this host's identity.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TokenBinding {
    /// The token signs this host in under its own identity.
    Matches,
    /// The token signs this host in as another record: viewers refuse it.
    Mismatch {
        bound_id: String,
        bound_name: String,
        /// Whether that other record is bound to some identity key (another
        /// host's, or this host's previous one) or to none (a console record).
        bound_key: bool,
    },
    /// The rendezvous predates `GET /api/device` (0.10.3 and older).
    Unknown,
}

/// Classify the `GET /api/device` answer against `own_id` (this identity's id).
pub(crate) fn classify(bound: Option<&BoundDevice>, own_id: &str) -> TokenBinding {
    match bound {
        None => TokenBinding::Unknown,
        Some(d) if d.device_id == own_id => TokenBinding::Matches,
        Some(d) => TokenBinding::Mismatch {
            bound_id: d.device_id.clone(),
            bound_name: d.name.clone(),
            bound_key: d.key_bound,
        },
    }
}

/// The operator-facing explanation of a mismatch (logged at startup, printed by
/// `rmdd set token`).
pub(crate) fn mismatch_message(own_id: &str, bound_id: &str, bound_name: &str) -> String {
    format!(
        "the rendezvous signs this host in as device {bound_id} ('{bound_name}'), but this \
         host's identity is device {own_id}. Every viewer refuses it (\"the host's proven \
         identity does not match the device you selected\"). Run `rmdd register` on this host \
         (it asks for the rendezvous account's username and password), then `rmdd restart`."
    )
}

/// Ask the rendezvous which record `token` is bound to and log an ERROR when it
/// is not this host's identity. Runs on its own thread so startup does not wait
/// on it; a failure to ask (offline, a rejected token the refresher handles, an
/// older rendezvous) is logged at debug level only.
pub(crate) fn spawn_token_binding_check(
    rest_base: String,
    token: Zeroizing<String>,
    own_id: String,
) {
    let spawned = std::thread::Builder::new()
        .name("rmd-token-check".into())
        .spawn(move || match AccountClient::new(&rest_base).token_device(&token) {
            Ok(bound) => match classify(bound.as_ref(), &own_id) {
                TokenBinding::Matches => {
                    tracing::info!(device_id = %own_id, "device token is bound to this host's identity")
                }
                TokenBinding::Mismatch {
                    bound_id,
                    bound_name,
                    ..
                } => tracing::error!(
                    token_device_id = %bound_id,
                    identity_device_id = %own_id,
                    "{}",
                    mismatch_message(&own_id, &bound_id, &bound_name)
                ),
                TokenBinding::Unknown => tracing::debug!(
                    "the rendezvous cannot report which device the token is bound to (older than 0.10.4)"
                ),
            },
            Err(e) => tracing::debug!(error = %e, "could not check which device the token is bound to"),
        });
    if let Err(e) = spawned {
        tracing::debug!(error = %e, "token binding check thread failed to start");
    }
}

/// Print a warning when a token just stored with `rmdd set token` is bound to
/// another record than this identity's. Best effort: silent when no rendezvous
/// URL is configured or the rendezvous cannot answer.
pub(crate) fn warn_if_token_mismatch(rendezvous_url: &str, token: &str, own_id: &str) {
    let client = AccountClient::new(&rmd_session::account::rest_base_from_ws(rendezvous_url));
    match client.token_device(token) {
        Ok(bound) => match classify(bound.as_ref(), own_id) {
            TokenBinding::Mismatch {
                bound_id,
                bound_name,
                ..
            } => eprintln!(
                "warning: {}",
                mismatch_message(own_id, &bound_id, &bound_name)
            ),
            TokenBinding::Matches | TokenBinding::Unknown => {}
        },
        Err(e) => eprintln!("note: could not check the token with the rendezvous ({e})"),
    }
}

/// Parsed `rmdd register` arguments.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RegisterArgs {
    /// `--name <name>`: the display name (default: the old entry's, else the
    /// host name).
    pub name: Option<String>,
    /// `--keep-old`: never offer to remove the entry the old token pointed at.
    pub keep_old: bool,
    /// `--enroll-token <token>`: unattended MSP or platform enrollment token
    /// (zero interactive prompts; also falls back to `RMD_ENROLL_TOKEN`, or
    /// `RMD_PLATFORM_TOKEN` when `--platform-enroll` is set).
    pub enroll_token: Option<String>,
    /// `--platform-enroll`: call `POST /api/platform/enroll` with
    /// `provisioning_token` instead of `POST /api/msp/enroll` with `enroll_token`.
    pub platform_enroll: bool,
    /// `--server <url>`: rendezvous / enrollment server URL override
    /// (e.g. `https://reachmy.dev` or `wss://reachmy.dev/ws`).
    pub server: Option<String>,
}

/// Parse the arguments after `register`. Interactive account credentials
/// (username/password) are deliberately not accepted here (argv is visible in
/// `ps` and shell history).
pub(crate) fn parse_args(args: &[String]) -> anyhow::Result<RegisterArgs> {
    let mut out = RegisterArgs::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(n) = a.strip_prefix("--name=") {
            let n = n.trim();
            anyhow::ensure!(!n.is_empty(), "--name needs a value");
            out.name = Some(n.to_string());
        } else if let Some(t) = a.strip_prefix("--enroll-token=") {
            let t = t.trim();
            anyhow::ensure!(!t.is_empty(), "--enroll-token needs a value");
            out.enroll_token = Some(t.to_string());
        } else if let Some(s) = a.strip_prefix("--server=") {
            let s = s.trim();
            anyhow::ensure!(!s.is_empty(), "--server needs a value");
            out.server = Some(s.to_string());
        } else {
            match a.as_str() {
                "--name" => {
                    let n = it
                        .next()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("--name needs a value"))?;
                    out.name = Some(n.to_string());
                }
                "--keep-old" => out.keep_old = true,
                "--enroll-token" => {
                    let t = it
                        .next()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("--enroll-token needs a value"))?;
                    out.enroll_token = Some(t.to_string());
                }
                "--platform-enroll" => out.platform_enroll = true,
                "--server" => {
                    let s = it
                        .next()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("--server needs a value"))?;
                    out.server = Some(s.to_string());
                }
                other => anyhow::bail!(
                    "unknown argument '{other}' (usage: rmdd register [--name <name>] [--keep-old] \
                     [--enroll-token <token>] [--platform-enroll] [--server <url>]; \
                     interactive username and password are asked on the terminal)"
                ),
            }
        }
    }
    Ok(out)
}

/// Normalize a server URL (HTTP(S) or WS(S)) into its REST base URL and its
/// signaling WebSocket URL (`ws(s)://.../ws`).
fn resolve_server_urls(raw: &str) -> anyhow::Result<(String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    anyhow::ensure!(!trimmed.is_empty(), "server URL must not be empty");
    let rest_base = rmd_session::account::rest_base_from_ws(trimmed);
    anyhow::ensure!(
        rest_base.starts_with("https://") || rest_base.starts_with("http://"),
        "server URL must start with https://, http://, wss://, or ws:// (got '{raw}')"
    );
    let ws_url = AccountClient::new(&rest_base).ws_url();
    Ok((rest_base, ws_url))
}

/// Perform unattended MSP/platform enrollment against `rest_base` and persist
/// `device_id`, `token`, and `rendezvous_url` into the encrypted `SettingsStore`.
pub(crate) fn enroll_unattended(
    rest_base: &str,
    default_ws_url: &str,
    enroll_token: &str,
    platform_enroll: bool,
    name: &str,
    identity: &DeviceIdentity,
    store_path: &std::path::Path,
) -> anyhow::Result<rmd_session::EnrollResponse> {
    let client = AccountClient::new(rest_base);
    let pubkey = identity.public_key_hex();
    let resp = if platform_enroll {
        client.enroll_platform(enroll_token, name, &pubkey)?
    } else {
        client.enroll_msp(enroll_token, name, &pubkey)?
    };
    let ws_url = resp
        .ws_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            resp.server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| resolve_server_urls(s).ok().map(|(_, ws)| ws))
        })
        .unwrap_or_else(|| default_ws_url.to_string());

    let token = Zeroizing::new(resp.token.clone());
    {
        let _lock = sset::lock(store_path)?;
        let mut store = SettingsStore::load(identity, store_path)?;
        store.set(sset::KEY_RENDEZVOUS_URL, &ws_url);
        store.set(sset::KEY_DEVICE_ID, &resp.device_id);
        store.set(sset::KEY_TOKEN, token.as_str());
        store.save(identity, store_path)?;
    }
    Ok(resp)
}

/// The machine's host name, for a default device name.
fn host_name() -> Option<String> {
    let out = std::process::Command::new("hostname").output().ok()?;
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !name.is_empty()).then_some(name)
}

/// `rmdd register [--name <name>] [--keep-old] [--enroll-token <token>] [--platform-enroll] [--server <url>]`.
pub(crate) fn run(args: &[String], identity_path: &std::path::Path) -> anyhow::Result<()> {
    let opts = parse_args(args.get(1..).unwrap_or_default())?;
    let id = DeviceIdentity::load_or_create(identity_path)?;
    let own_id = id.device_id();
    let store_path = SettingsStore::default_path();

    // Unattended enrollment token: `--enroll-token`, else `RMD_ENROLL_TOKEN`,
    // else (with `--platform-enroll`) `RMD_PLATFORM_TOKEN`.
    let enroll_token = opts
        .enroll_token
        .clone()
        .or_else(|| {
            std::env::var("RMD_ENROLL_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            opts.platform_enroll
                .then(|| {
                    std::env::var("RMD_PLATFORM_TOKEN")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .flatten()
        })
        .map(Zeroizing::new);

    if let Some(enroll_token) = enroll_token {
        let server_raw = opts
            .server
            .clone()
            .or_else(|| {
                std::env::var("RMD_SERVER_URL")
                    .ok()
                    .filter(|u| !u.trim().is_empty())
            })
            .or_else(|| {
                SettingsStore::load(&id, &store_path)
                    .ok()
                    .and_then(|s| s.get(sset::KEY_RENDEZVOUS_URL).map(str::to_string))
                    .filter(|u| !u.is_empty())
            })
            .or_else(|| {
                std::env::var("RMD_RENDEZVOUS_URL")
                    .ok()
                    .filter(|u| !u.trim().is_empty())
            })
            .unwrap_or_else(|| crate::quick_support::DEFAULT_QUICK_SUPPORT_URL.to_string());
        let (rest_base, default_ws_url) = resolve_server_urls(&server_raw)?;
        let name = opts
            .name
            .clone()
            .or_else(|| std::env::var("RMD_NAME").ok().filter(|n| !n.is_empty()))
            .or_else(host_name)
            .unwrap_or_else(|| "rmd-host".to_string());
        let resp = enroll_unattended(
            &rest_base,
            &default_ws_url,
            &enroll_token,
            opts.platform_enroll,
            &name,
            &id,
            &store_path,
        )?;
        let mode = if opts.platform_enroll {
            "platform"
        } else {
            "MSP"
        };
        println!(
            "Enrolled '{name}' ({mode}) as device {} on {rest_base}; credentials stored ({}).",
            resp.device_id,
            store_path.display()
        );
        return Ok(());
    }

    if opts.platform_enroll {
        anyhow::bail!(
            "--platform-enroll requires --enroll-token <TOKEN> (or RMD_ENROLL_TOKEN / RMD_PLATFORM_TOKEN)"
        );
    }

    let (rendezvous_url, old_token) = {
        let store = SettingsStore::load(&id, &store_path)?;
        let url = opts
            .server
            .clone()
            .or_else(|| store.get(sset::KEY_RENDEZVOUS_URL).map(str::to_string))
            .or_else(|| std::env::var("RMD_RENDEZVOUS_URL").ok())
            .filter(|u| !u.is_empty());
        // The token the daemon would use (store, then token file, then env).
        let token = crate::read_token(Some(&store))
            .ok()
            .filter(|t| !t.is_empty());
        (url, token)
    };
    let rendezvous_url = rendezvous_url.ok_or_else(|| {
        anyhow::anyhow!("no rendezvous URL: run `rmdd set rendezvous_url wss://<host>/ws` first")
    })?;
    let (rest_base, normalized_ws_url) = resolve_server_urls(&rendezvous_url)?;
    let client = AccountClient::new(&rest_base);

    println!("This host's identity: device {own_id}");
    // The entry the stored token signs this host in as, if the rendezvous says.
    let old = match &old_token {
        Some(t) => match client.token_device(t) {
            Ok(Some(d)) => Some(d),
            Ok(None) => {
                println!(
                    "(the rendezvous is older than 0.10.4 and cannot say which entry the stored \
                     token belongs to; nothing will be removed)"
                );
                None
            }
            Err(e) => {
                println!("(the stored token is not accepted: {e})");
                None
            }
        },
        None => None,
    };
    let stale = match classify(old.as_ref(), &own_id) {
        TokenBinding::Matches => {
            println!(
                "Already registered under this identity; registering again issues a new token."
            );
            None
        }
        TokenBinding::Mismatch {
            bound_id,
            bound_name,
            bound_key,
        } => {
            println!(
                "The stored token signs this host in as device {bound_id} ('{bound_name}'), which \
                 is not this host's identity, so viewers refuse it."
            );
            Some((bound_id, bound_name, bound_key))
        }
        TokenBinding::Unknown => None,
    };
    let name = opts
        .name
        .clone()
        .or_else(|| stale.as_ref().map(|(_, n, _)| n.clone()))
        .or_else(|| std::env::var("RMD_NAME").ok().filter(|n| !n.is_empty()))
        .or_else(host_name)
        .unwrap_or_else(|| "rmd-host".to_string());

    println!(
        "Sign in to {rest_base} with the account this host belongs to. The password is sent \
         once to register the host and is not stored."
    );
    let user = tty::prompt("Username: ", false)?;
    anyhow::ensure!(!user.trim().is_empty(), "no username given");
    let pass = tty::prompt("Password: ", true)?;
    anyhow::ensure!(!pass.is_empty(), "no password given");

    let token = Zeroizing::new(client.register_device(
        user.trim(),
        &pass,
        &own_id,
        &name,
        &id.public_key_hex(),
        "host",
    )?);
    {
        // Hold the lock only across the load-modify-save, not the prompts.
        let _lock = sset::lock(&store_path)?;
        let mut store = SettingsStore::load(&id, &store_path)?;
        if opts.server.is_some() {
            store.set(sset::KEY_RENDEZVOUS_URL, &normalized_ws_url);
        }
        store.set(sset::KEY_TOKEN, token.as_str());
        store.save(&id, &store_path)?;
    }
    println!(
        "Registered '{name}' as device {own_id}; its token is stored ({}).",
        store_path.display()
    );

    if let Some((old_id, old_name, old_key)) = stale {
        if opts.keep_old {
            println!("Kept the old entry '{old_name}' ({old_id}) (--keep-old).");
        } else {
            // A keyless entry can never be verified by a viewer: remove it by
            // default. An entry bound to another key may be another live device
            // whose token was copied here: keep it unless the operator says so.
            let question = if old_key {
                format!(
                    "Remove the old entry '{old_name}' ({old_id})? It is bound to a different \
                     identity key; remove it only if that key is gone. [y/N] "
                )
            } else {
                format!(
                    "Remove the old entry '{old_name}' ({old_id})? No host can prove it. [Y/n] "
                )
            };
            if tty::confirm(&question, !old_key)? {
                // The server deletes only within the signed-in account.
                match client.delete_device(user.trim(), &pass, &old_id) {
                    Ok(()) => println!("Removed the old entry '{old_name}' ({old_id})."),
                    Err(e) => println!(
                        "Could not remove the old entry ({e}); remove it from the web console."
                    ),
                }
            } else {
                println!(
                    "Kept the old entry '{old_name}' ({old_id}); remove it from the web console."
                );
            }
        }
    }
    println!(
        "Restart the host to sign in under its own identity: rmdd restart\n\
         Viewers list it as '{name}' (device {own_id}); connect to that entry. A viewer pins \
         its key on the first connection."
    );
    Ok(())
}

/// Terminal prompts that read from the controlling terminal only, never stdin
/// redirected from a file or pipe (and never argv / env), with echo off for
/// secrets.
mod tty {
    use zeroize::Zeroizing;

    /// Ask `question` and read a yes/no answer; an empty answer is `default`.
    pub(super) fn confirm(question: &str, default: bool) -> anyhow::Result<bool> {
        let a = prompt(question, false)?;
        Ok(match a.trim().to_ascii_lowercase().as_str() {
            "" => default,
            "y" | "yes" => true,
            _ => false,
        })
    }

    /// Print `prompt` and read one line from the terminal; `hidden` turns the
    /// terminal's echo off while reading.
    #[cfg(unix)]
    pub(super) fn prompt(prompt: &str, hidden: bool) -> anyhow::Result<Zeroizing<String>> {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| {
                anyhow::anyhow!(
                    "`rmdd register` asks for the account username and password on a terminal, \
                     and none is available ({e})"
                )
            })?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        let fd = tty.as_raw_fd();
        // Echo off for the duration of the read (restored by the guard, also on
        // an error); ECHONL still echoes the Enter so the cursor moves on.
        let _echo = if hidden {
            Some(EchoOff::new(fd)?)
        } else {
            None
        };
        let mut line = Zeroizing::new(Vec::new());
        let mut byte = [0u8; 1];
        loop {
            match tty.read(&mut byte)? {
                0 => break,
                _ if byte[0] == b'\n' => break,
                _ => line.push(byte[0]),
            }
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        let text = std::str::from_utf8(&line)
            .map_err(|_| anyhow::anyhow!("the input is not UTF-8"))?
            .to_string();
        Ok(Zeroizing::new(text))
    }

    /// Restores the terminal's saved attributes on drop.
    #[cfg(unix)]
    struct EchoOff {
        fd: std::os::fd::RawFd,
        saved: libc::termios,
    }

    #[cfg(unix)]
    impl EchoOff {
        fn new(fd: std::os::fd::RawFd) -> anyhow::Result<Self> {
            // SAFETY: `termios` is plain old data, so all-zero is a valid value to
            // pass as the out-parameter, which `tcgetattr` fully writes on success.
            let mut saved: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: `fd` is an open terminal descriptor owned by the caller for
            // this guard's lifetime; `saved` is a valid, writable `termios`.
            if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
                anyhow::bail!("could not read the terminal settings");
            }
            let mut quiet = saved;
            quiet.c_lflag &= !libc::ECHO;
            quiet.c_lflag |= libc::ECHONL;
            // SAFETY: as above; `quiet` is a valid `termios` derived from the
            // terminal's own settings.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
                anyhow::bail!("could not turn the terminal echo off");
            }
            Ok(Self { fd, saved })
        }
    }

    #[cfg(unix)]
    impl Drop for EchoOff {
        fn drop(&mut self) {
            // SAFETY: restores the attributes read from the same open descriptor
            // in `new`; the descriptor outlives this guard (declared after it).
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
            }
        }
    }

    /// Windows console echo suppression guard (`SetConsoleMode`).
    #[cfg(windows)]
    struct WinEchoOff {
        handle: *mut std::ffi::c_void,
        saved: u32,
    }

    #[cfg(windows)]
    impl WinEchoOff {
        fn new() -> Option<Self> {
            const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
            const ENABLE_ECHO_INPUT: u32 = 0x0004;
            unsafe extern "system" {
                fn GetStdHandle(n_std_handle: u32) -> *mut std::ffi::c_void;
                fn GetConsoleMode(h_console: *mut std::ffi::c_void, lp_mode: *mut u32) -> i32;
                fn SetConsoleMode(h_console: *mut std::ffi::c_void, dw_mode: u32) -> i32;
            }
            // SAFETY: Win32 console handle & mode queries on standard input.
            unsafe {
                let handle = GetStdHandle(STD_INPUT_HANDLE);
                if handle.is_null() || handle as isize == -1 {
                    return None;
                }
                let mut saved = 0u32;
                if GetConsoleMode(handle, &mut saved) == 0 {
                    return None;
                }
                if SetConsoleMode(handle, saved & !ENABLE_ECHO_INPUT) == 0 {
                    return None;
                }
                Some(Self { handle, saved })
            }
        }
    }

    #[cfg(windows)]
    impl Drop for WinEchoOff {
        fn drop(&mut self) {
            unsafe extern "system" {
                fn SetConsoleMode(h_console: *mut std::ffi::c_void, dw_mode: u32) -> i32;
            }
            // SAFETY: restores the console mode captured in `new`.
            unsafe {
                SetConsoleMode(self.handle, self.saved);
            }
        }
    }

    /// Non-Unix console prompt. On Windows, disables console echo while typing
    /// hidden secrets (`SetConsoleMode`) and restores it on drop.
    #[cfg(not(unix))]
    pub(super) fn prompt(prompt: &str, hidden: bool) -> anyhow::Result<Zeroizing<String>> {
        use std::io::{BufRead, IsTerminal, Write};
        anyhow::ensure!(
            std::io::stdin().is_terminal(),
            "`rmdd register` asks for the account username and password on a console, and \
             stdin is not one"
        );
        #[cfg(windows)]
        let _echo_guard = if hidden {
            let g = WinEchoOff::new();
            if g.is_none() {
                eprintln!("(note: could not hide console echo)");
            }
            g
        } else {
            None
        };
        #[cfg(not(windows))]
        if hidden {
            eprintln!("(note: the console shows what you type here)");
        }
        eprint!("{prompt}");
        std::io::stderr().flush().ok();
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().lock().read_line(&mut line)?;
        if hidden {
            eprintln!();
        }
        let len = line.trim_end_matches(['\r', '\n']).len();
        line.truncate(len);
        Ok(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bound(id: &str, key_bound: bool) -> BoundDevice {
        BoundDevice {
            device_id: id.into(),
            name: "Office Mac".into(),
            role: "host".into(),
            key_bound,
        }
    }

    #[test]
    fn classify_compares_the_bound_record_with_the_identity() {
        let own = "273e3f9cc3050d364f2a9d6ac0a14c3d";
        assert_eq!(classify(None, own), TokenBinding::Unknown);
        assert_eq!(
            classify(Some(&bound(own, true)), own),
            TokenBinding::Matches
        );
        assert_eq!(
            classify(Some(&bound("dd073fd900d14c6f8a3b2e1d0c9b8a71", false)), own),
            TokenBinding::Mismatch {
                bound_id: "dd073fd900d14c6f8a3b2e1d0c9b8a71".into(),
                bound_name: "Office Mac".into(),
                bound_key: false,
            }
        );
    }

    #[test]
    fn mismatch_message_names_both_ids_and_the_fix() {
        let m = mismatch_message("aaaa", "bbbb", "Office Mac");
        assert!(m.contains("device bbbb ('Office Mac')"));
        assert!(m.contains("identity is device aaaa"));
        assert!(m.contains("rmdd register"));
    }

    #[test]
    fn register_args_take_no_credentials() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args(&[]).unwrap(), RegisterArgs::default());
        assert_eq!(
            parse_args(&s(&["--name", "Office Mac", "--keep-old"])).unwrap(),
            RegisterArgs {
                name: Some("Office Mac".into()),
                keep_old: true,
                enroll_token: None,
                platform_enroll: false,
                server: None,
            }
        );
        assert_eq!(
            parse_args(&s(&[
                "--enroll-token",
                "msp_tok_123",
                "--server",
                "https://reachmy.dev",
                "--name",
                "Edge-01",
            ]))
            .unwrap(),
            RegisterArgs {
                name: Some("Edge-01".into()),
                keep_old: false,
                enroll_token: Some("msp_tok_123".into()),
                platform_enroll: false,
                server: Some("https://reachmy.dev".into()),
            }
        );
        assert_eq!(
            parse_args(&s(&[
                "--enroll-token=plat_tok_999",
                "--platform-enroll",
                "--server=https://oem.example.com",
            ]))
            .unwrap(),
            RegisterArgs {
                name: None,
                keep_old: false,
                enroll_token: Some("plat_tok_999".into()),
                platform_enroll: true,
                server: Some("https://oem.example.com".into()),
            }
        );
        assert!(parse_args(&s(&["--name"])).is_err());
        assert!(parse_args(&s(&["--enroll-token"])).is_err());
        assert!(parse_args(&s(&["--server"])).is_err());
        assert!(parse_args(&s(&["alice"])).is_err());
        assert!(parse_args(&s(&["--password", "x"])).is_err());
    }

    #[test]
    fn unattended_msp_and_platform_enroll_persist_settings() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        let read_req = |stream: &mut std::net::TcpStream| -> (String, String) {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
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
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body).unwrap();
            }
            (
                req_line.trim().to_string(),
                String::from_utf8(body).unwrap(),
            )
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let id = DeviceIdentity::generate().unwrap();
        let expected_pubkey = id.public_key_hex();
        let expected_pk_for_server = expected_pubkey.clone();

        let server = std::thread::spawn(move || {
            // 1. MSP enroll
            let (mut s1, _) = listener.accept().unwrap();
            let (line1, body1) = read_req(&mut s1);
            assert_eq!(line1, "POST /api/msp/enroll HTTP/1.1");
            let v1: serde_json::Value = serde_json::from_str(&body1).unwrap();
            assert_eq!(v1["enroll_token"], "folder-tok-1");
            assert_eq!(v1["name"], "Kiosk-A");
            assert_eq!(v1["pubkey"], expected_pk_for_server);
            let b1 =
                r#"{"device_id":"dev-msp-1","token":"tok-msp-1","ws_url":"wss://msp.example/ws"}"#;
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b1.len(),
                b1
            );
            s1.write_all(r1.as_bytes()).unwrap();

            // 2. Platform enroll
            let (mut s2, _) = listener.accept().unwrap();
            let (line2, body2) = read_req(&mut s2);
            assert_eq!(line2, "POST /api/platform/enroll HTTP/1.1");
            let v2: serde_json::Value = serde_json::from_str(&body2).unwrap();
            assert_eq!(v2["provisioning_token"], "plat-tok-2");
            assert_eq!(v2["name"], "Robot-7");
            assert_eq!(v2["pubkey"], expected_pk_for_server);
            let b2 = r#"{"device_id":"dev-plat-2","token":"tok-plat-2"}"#;
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b2.len(),
                b2
            );
            s2.write_all(r2.as_bytes()).unwrap();
        });

        let base = format!("http://{addr}");
        let default_ws = format!("ws://{addr}/ws");
        let dir = std::env::temp_dir().join(format!("rmd-enroll-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p1 = dir.join("msp.enc");
        let resp1 = enroll_unattended(
            &base,
            &default_ws,
            "folder-tok-1",
            false,
            "Kiosk-A",
            &id,
            &p1,
        )
        .unwrap();
        assert_eq!(resp1.device_id, "dev-msp-1");
        let loaded1 = SettingsStore::load(&id, &p1).unwrap();
        assert_eq!(loaded1.get(sset::KEY_DEVICE_ID), Some("dev-msp-1"));
        assert_eq!(loaded1.get(sset::KEY_TOKEN), Some("tok-msp-1"));
        assert_eq!(
            loaded1.get(sset::KEY_RENDEZVOUS_URL),
            Some("wss://msp.example/ws")
        );

        let p2 = dir.join("plat.enc");
        let resp2 =
            enroll_unattended(&base, &default_ws, "plat-tok-2", true, "Robot-7", &id, &p2).unwrap();
        assert_eq!(resp2.device_id, "dev-plat-2");
        let loaded2 = SettingsStore::load(&id, &p2).unwrap();
        assert_eq!(loaded2.get(sset::KEY_DEVICE_ID), Some("dev-plat-2"));
        assert_eq!(loaded2.get(sset::KEY_TOKEN), Some("tok-plat-2"));
        assert_eq!(
            loaded2.get(sset::KEY_RENDEZVOUS_URL),
            Some(default_ws.as_str())
        );

        let _ = std::fs::remove_dir_all(&dir);
        server.join().unwrap();
    }
}
