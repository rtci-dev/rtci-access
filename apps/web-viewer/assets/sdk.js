/**
 * ReachMyDevice / RTCI Access Embeddable Web-Viewer SDK.
 *
 * Mounts an isolated, end-to-end-encrypted browser KVM / terminal iframe into
 * any web application without ever placing session tokens in URLs.
 *
 * Usage:
 *   const session = window.ReachMyDevice.mount({
 *     container: "#kvm",
 *     sessionToken: "<short-lived-session-token>",
 *     deviceId: "<host-device-id>",
 *     mode: "desktop",          // "desktop" | "terminal"
 *     theme: "dark",            // "dark" | "light"
 *     baseUrl: "https://reachmy.dev",
 *     onReady: ({ host }) => {},
 *     onState: ({ state, reason }) => {},
 *     onDisconnect: ({ reason }) => {},
 *     onError: (err) => {},
 *   });
 *   session.setMode("terminal");
 *   session.setTheme("light");
 *   session.destroy();
 */
(function (globalScope) {
  "use strict";

  const DEFAULT_BASE_URL = "https://reachmy.dev";
  const VALID_MODES = new Set(["desktop", "terminal"]);
  const VALID_THEMES = new Set(["dark", "light"]);

  function normalizeMode(mode) {
    if (typeof mode === "string" && VALID_MODES.has(mode.toLowerCase())) {
      return mode.toLowerCase();
    }
    return "desktop";
  }

  function normalizeTheme(theme) {
    if (typeof theme === "string" && VALID_THEMES.has(theme.toLowerCase())) {
      return theme.toLowerCase();
    }
    return "dark";
  }

  function resolveContainer(container) {
    if (typeof container === "string") {
      const el = document.querySelector(container);
      if (!el) {
        throw new Error("ReachMyDevice.mount: container selector not found: " + container);
      }
      return el;
    }
    if (container && typeof container.appendChild === "function") {
      return container;
    }
    throw new Error("ReachMyDevice.mount: container must be a DOM Element or CSS selector");
  }

  function resolveViewerUrl(baseUrl, deviceId, mode, theme) {
    const rawBase = typeof baseUrl === "string" && baseUrl.trim() ? baseUrl.trim() : DEFAULT_BASE_URL;
    const parsed = new URL(rawBase, globalScope.location ? globalScope.location.href : undefined);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("ReachMyDevice.mount: baseUrl must use https:// or http://");
    }
    const basePath = parsed.pathname.replace(/\/+$/, "");
    const appPath = basePath.endsWith("/app") ? basePath + "/" : basePath + "/app/";
    const iframeUrl = new URL(appPath, parsed.origin);
    // Token is NEVER placed in the iframe URL — delivered exclusively via postMessage.
    iframeUrl.searchParams.set("embed", "1");
    iframeUrl.searchParams.set("host", deviceId);
    iframeUrl.searchParams.set("mode", mode);
    iframeUrl.searchParams.set("theme", theme);
    return {
      src: iframeUrl.toString(),
      origin: parsed.origin,
    };
  }

  function mount(options) {
    if (!options || typeof options !== "object") {
      throw new Error("ReachMyDevice.mount: options object is required");
    }
    const containerEl = resolveContainer(options.container);
    let token = typeof options.sessionToken === "string" ? options.sessionToken.trim() : "";
    if (!token) {
      throw new Error("ReachMyDevice.mount: non-empty sessionToken is required");
    }
    const deviceId = typeof options.deviceId === "string" ? options.deviceId.trim() : "";
    if (!deviceId) {
      throw new Error("ReachMyDevice.mount: non-empty deviceId is required");
    }

    let currentMode = normalizeMode(options.mode);
    let currentTheme = normalizeTheme(options.theme);
    const { src, origin: viewerOrigin } = resolveViewerUrl(
      options.baseUrl,
      deviceId,
      currentMode,
      currentTheme
    );

    const iframe = document.createElement("iframe");
    iframe.src = src;
    iframe.title = "RTCI Access Remote Session";
    iframe.allow = "clipboard-read; clipboard-write; fullscreen; autoplay";
    iframe.setAttribute("allowfullscreen", "true");
    iframe.style.width = "100%";
    iframe.style.height = "100%";
    iframe.style.border = "0";
    iframe.style.display = "block";

    let initialized = false;
    let destroyed = false;

    function postToViewer(payload) {
      if (destroyed || !iframe.contentWindow) {
        return;
      }
      iframe.contentWindow.postMessage(payload, viewerOrigin);
    }

    function onMessage(event) {
      if (destroyed) {
        return;
      }
      // Strict origin + exact iframe Window source verification.
      if (event.origin !== viewerOrigin) {
        return;
      }
      if (!iframe.contentWindow || event.source !== iframe.contentWindow) {
        return;
      }
      const data = event.data;
      if (!data || typeof data !== "object" || typeof data.type !== "string") {
        return;
      }

      if (data.type === "rmd:ready") {
        if (!initialized && token) {
          initialized = true;
          postToViewer({
            type: "rmd:init",
            sessionToken: token,
            mode: currentMode,
            theme: currentTheme,
          });
        }
        if (typeof options.onReady === "function") {
          options.onReady({ host: data.host || deviceId, iframe });
        }
      } else if (data.type === "rmd:state") {
        const state = typeof data.state === "string" ? data.state : "unknown";
        const reason = typeof data.reason === "string" ? data.reason : undefined;
        if (typeof options.onState === "function") {
          options.onState({ state, reason });
        }
        if (state === "disconnected" && typeof options.onDisconnect === "function") {
          options.onDisconnect({ reason });
        }
      } else if (data.type === "rmd:error") {
        const message =
          typeof data.message === "string" && data.message ? data.message : "Viewer error";
        if (typeof options.onError === "function") {
          options.onError(new Error(message));
        }
      }
    }

    globalScope.addEventListener("message", onMessage);
    containerEl.appendChild(iframe);

    return {
      iframe,
      setMode(nextMode) {
        currentMode = normalizeMode(nextMode);
        if (initialized) {
          postToViewer({ type: "rmd:config", mode: currentMode });
        }
      },
      setTheme(nextTheme) {
        currentTheme = normalizeTheme(nextTheme);
        if (initialized) {
          postToViewer({ type: "rmd:config", theme: currentTheme });
        }
      },
      destroy() {
        if (destroyed) {
          return;
        }
        destroyed = true;
        token = "";
        globalScope.removeEventListener("message", onMessage);
        if (iframe.parentNode) {
          iframe.parentNode.removeChild(iframe);
        }
      },
    };
  }

  globalScope.ReachMyDevice = Object.freeze({
    mount,
  });
})(typeof window !== "undefined" ? window : globalThis);
