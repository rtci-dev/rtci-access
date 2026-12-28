//! Embeddable iframe viewer mode (`?embed=1&host=<device_id>&mode=desktop|terminal&theme=dark|light`).
//!
//! Security model:
//! - Session tokens are NEVER read from URL query parameters and NEVER written
//!   to `localStorage` or `sessionStorage`.
//! - When `embed=1`, the viewer applies compact chrome (`data-embed="1"`,
//!   `data-theme`, `data-mode`), posts `{ type: "rmd:ready", host }` to
//!   `window.parent`, and waits for a one-time `{ type: "rmd:init", sessionToken,
//!   mode?, theme? }` message whose `event.source === window.parent` and whose
//!   `sessionToken` is a non-empty string.
//! - The parent's `event.origin` is pinned on `rmd:init`. All outbound state /
//!   error notifications (`rmd:state`, `rmd:error`) target that exact origin, and
//!   all subsequent dynamic `{ type: "rmd:config", mode?, theme? }` messages are
//!   accepted ONLY from that same bound `event.source` and `event.origin`.

use crate::{Config, default_ws_base, run_with_config, session_token, set_status, show_error};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;
use web_sys::MessageEvent;

/// Bound parent origin for an active embedded viewer session.
struct EmbedContext {
    parent_origin: String,
    mode: String,
    theme: String,
}

thread_local! {
    static EMBED_CTX: RefCell<Option<EmbedContext>> = const { RefCell::new(None) };
}

/// Normalize viewer mode (`"desktop"` default, or `"terminal"`).
pub(crate) fn normalize_mode(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim) {
        Some(m) if m.eq_ignore_ascii_case("terminal") => "terminal",
        _ => "desktop",
    }
}

/// Normalize viewer theme (`"dark"` default, or `"light"`).
pub(crate) fn normalize_theme(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim) {
        Some(t) if t.eq_ignore_ascii_case("light") => "light",
        _ => "dark",
    }
}

/// Whether the current page URL requests embedded mode (`?embed=1`) with a
/// non-empty `host` parameter.
pub(crate) fn is_embed_mode() -> bool {
    let Some(params) = query_params() else {
        return false;
    };
    params.get("embed").as_deref() == Some("1")
        && params.get("host").is_some_and(|h| !h.trim().is_empty())
}

fn query_params() -> Option<web_sys::UrlSearchParams> {
    let search = web_sys::window()?.location().search().ok()?;
    web_sys::UrlSearchParams::new_with_str(&search).ok()
}

/// True when running inside an iframe (`window.parent && window.parent !== window`).
fn parent_window(window: &web_sys::Window) -> Option<web_sys::Window> {
    let parent = window.parent().ok().flatten()?;
    if js_sys::Object::is(parent.as_ref(), window.as_ref()) {
        None
    } else {
        Some(parent)
    }
}

/// Apply compact embedded chrome attributes (`data-embed="1"`, `data-theme`,
/// `data-mode`) on `document.documentElement` and sync `#screen` preferences.
pub(crate) fn apply_embed_prefs(mode: &str, theme: &str) {
    let mode = normalize_mode(Some(mode));
    let theme = normalize_theme(Some(theme));
    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(doc) = window.document() else {
        return;
    };
    if let Some(root) = doc.document_element() {
        let _ = root.set_attribute("data-embed", "1");
        let _ = root.set_attribute("data-theme", theme);
        let _ = root.set_attribute("data-mode", mode);
    }
    if let Some(screen) = doc
        .get_element_by_id("screen")
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let ds = screen.dataset();
        if mode == "terminal" {
            let _ = ds.set("qualityMode", "crisp");
            let _ = ds.set("chroma444", "1");
            let _ = screen.focus();
        } else {
            let _ = ds.set("qualityMode", "responsive");
            let _ = ds.set("chroma444", "0");
        }
        if let Ok(ev) = web_sys::Event::new("rmd-quality-change") {
            let _ = doc.dispatch_event(&ev);
        }
    }
    if let Ok(ev) = web_sys::Event::new("rmd-embed-config") {
        let _ = doc.dispatch_event(&ev);
    }
    EMBED_CTX.with(|ctx| {
        if let Some(c) = ctx.borrow_mut().as_mut() {
            c.mode = mode.to_string();
            c.theme = theme.to_string();
        }
    });
}

/// Post `{ type: "rmd:state", state, reason? }` to the bound parent origin.
/// No-op when not running in an initialized embedded session.
pub(crate) fn notify_state(state: &str, reason: Option<&str>) {
    let origin = EMBED_CTX.with(|ctx| ctx.borrow().as_ref().map(|c| c.parent_origin.clone()));
    let Some(origin) = origin else {
        return;
    };
    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(parent) = parent_window(&window) else {
        return;
    };
    let payload = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&payload, &"type".into(), &"rmd:state".into());
    let _ = js_sys::Reflect::set(&payload, &"state".into(), &state.into());
    if let Some(r) = reason.filter(|s| !s.is_empty()) {
        let _ = js_sys::Reflect::set(&payload, &"reason".into(), &r.into());
    }
    let _ = parent.post_message(&payload, &origin);
}

/// Post `{ type: "rmd:error", message }` to the bound parent origin.
/// No-op when not running in an initialized embedded session.
pub(crate) fn notify_error(message: &str) {
    let origin = EMBED_CTX.with(|ctx| ctx.borrow().as_ref().map(|c| c.parent_origin.clone()));
    let Some(origin) = origin else {
        return;
    };
    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(parent) = parent_window(&window) else {
        return;
    };
    let payload = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&payload, &"type".into(), &"rmd:error".into());
    let _ = js_sys::Reflect::set(&payload, &"message".into(), &message.into());
    let _ = parent.post_message(&payload, &origin);
}

fn js_string_field(obj: &JsValue, key: &str) -> Option<String> {
    if !obj.is_object() || obj.is_null() {
        return None;
    }
    js_sys::Reflect::get(obj, &JsValue::from_str(key))
        .ok()
        .and_then(|v| v.as_string())
}

/// Start embedded mode: apply compact chrome, emit `rmd:ready` to `window.parent`,
/// wait for `rmd:init` with an in-memory `sessionToken`, and handle dynamic
/// `rmd:config` updates from the same bound parent origin.
pub(crate) fn start_embedded() {
    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(params) = query_params() else {
        return;
    };
    let host_id = params.get("host").unwrap_or_default().trim().to_string();
    if host_id.is_empty() {
        show_error("missing ?host= (the host device id)");
        return;
    }
    let server = match params
        .get("server")
        .filter(|s| !s.is_empty())
        .or_else(|| default_ws_base(&window))
    {
        Some(s) => s,
        None => {
            show_error("missing ?server=");
            return;
        }
    };
    let initial_mode = normalize_mode(params.get("mode").as_deref()).to_string();
    let initial_theme = normalize_theme(params.get("theme").as_deref()).to_string();
    apply_embed_prefs(&initial_mode, &initial_theme);

    let Some(parent) = parent_window(&window) else {
        // Not inside an iframe: only connect if sessionStorage already holds a token.
        if let Some(token) = session_token() {
            let cfg = Config {
                server,
                token,
                host_id,
            };
            spawn_local(async move {
                if let Err(e) = run_with_config(cfg).await {
                    web_sys::console::error_1(&format!("[rmd-web-viewer] fatal: {e}").into());
                    show_error(&e);
                }
            });
        } else {
            set_status("waiting for host application…");
        }
        return;
    };

    set_status("waiting for host application…");

    let initialized = Rc::new(Cell::new(false));
    let current_mode = Rc::new(RefCell::new(initial_mode));
    let current_theme = Rc::new(RefCell::new(initial_theme));

    // Register message listener BEFORE posting `rmd:ready` so we never miss
    // a synchronous or fast `rmd:init` response from the parent.
    {
        let parent_for_cb = parent.clone();
        let host_for_cb = host_id.clone();
        let server_for_cb = server.clone();
        let initialized = initialized.clone();
        let current_mode = current_mode.clone();
        let current_theme = current_theme.clone();
        let cb = Closure::<dyn FnMut(MessageEvent)>::new(move |ev: MessageEvent| {
            // Strictly validate that the message came directly from `window.parent`.
            let Some(source) = ev.source() else {
                return;
            };
            if !js_sys::Object::is(source.as_ref(), parent_for_cb.as_ref()) {
                return;
            }
            let origin = ev.origin();
            if origin.is_empty() {
                return;
            }
            let data = ev.data();
            let Some(msg_type) = js_string_field(&data, "type") else {
                return;
            };

            if !initialized.get() {
                if msg_type != "rmd:init" {
                    return;
                }
                let Some(token) = js_string_field(&data, "sessionToken")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    web_sys::console::warn_1(
                        &"[rmd] embed: ignoring rmd:init with empty sessionToken".into(),
                    );
                    return;
                };

                let next_mode = js_string_field(&data, "mode")
                    .map(|m| normalize_mode(Some(&m)).to_string())
                    .unwrap_or_else(|| current_mode.borrow().clone());
                let next_theme = js_string_field(&data, "theme")
                    .map(|t| normalize_theme(Some(&t)).to_string())
                    .unwrap_or_else(|| current_theme.borrow().clone());

                *current_mode.borrow_mut() = next_mode.clone();
                *current_theme.borrow_mut() = next_theme.clone();
                initialized.set(true);

                EMBED_CTX.with(|ctx| {
                    *ctx.borrow_mut() = Some(EmbedContext {
                        parent_origin: origin.clone(),
                        mode: next_mode.clone(),
                        theme: next_theme.clone(),
                    });
                });
                apply_embed_prefs(&next_mode, &next_theme);

                // Keep token strictly in memory — NEVER write to localStorage or sessionStorage.
                let cfg = Config {
                    server: server_for_cb.clone(),
                    token,
                    host_id: host_for_cb.clone(),
                };
                spawn_local(async move {
                    if let Err(e) = run_with_config(cfg).await {
                        web_sys::console::error_1(&format!("[rmd-web-viewer] fatal: {e}").into());
                        show_error(&e);
                    }
                });
                return;
            }

            // Already initialized: enforce strict bound parent origin for dynamic config.
            let origin_matches = EMBED_CTX.with(|ctx| {
                ctx.borrow()
                    .as_ref()
                    .is_some_and(|c| c.parent_origin == origin)
            });
            if !origin_matches {
                return;
            }

            if msg_type == "rmd:config" {
                if let Some(m) = js_string_field(&data, "mode") {
                    *current_mode.borrow_mut() = normalize_mode(Some(&m)).to_string();
                }
                if let Some(t) = js_string_field(&data, "theme") {
                    *current_theme.borrow_mut() = normalize_theme(Some(&t)).to_string();
                }
                let m = current_mode.borrow().clone();
                let t = current_theme.borrow().clone();
                apply_embed_prefs(&m, &t);
            }
        });
        let _ = window.add_event_listener_with_callback("message", cb.as_ref().unchecked_ref());
        cb.forget();
    }

    // Announce readiness to the embedding parent window (contains no secrets).
    let ready = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&ready, &"type".into(), &"rmd:ready".into());
    let _ = js_sys::Reflect::set(&ready, &"host".into(), &host_id.into());
    let _ = parent.post_message(&ready, "*");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_mode_and_theme_defaults() {
        assert_eq!(normalize_mode(None), "desktop");
        assert_eq!(normalize_mode(Some("desktop")), "desktop");
        assert_eq!(normalize_mode(Some("terminal")), "terminal");
        assert_eq!(normalize_mode(Some("TERMINAL")), "terminal");
        assert_eq!(normalize_mode(Some("unknown")), "desktop");

        assert_eq!(normalize_theme(None), "dark");
        assert_eq!(normalize_theme(Some("dark")), "dark");
        assert_eq!(normalize_theme(Some("light")), "light");
        assert_eq!(normalize_theme(Some("LIGHT")), "light");
        assert_eq!(normalize_theme(Some("sepia")), "dark");
    }
}
