# OEM Embedded KVM & Terminal Reference Example

Embed end-to-end-encrypted live browser KVM + terminal access into your robotics,
drone, ROS2, or kiosk fleet portal in under 2 minutes — with zero browser
extensions and zero tokens in URLs.

## Architecture

1. **Edge device enrollment (`enroll-ros2-edge.sh`)** — Runs once on each
   Linux/ROS2 unit (e.g. Jetson Orin, Raspberry Pi, industrial IPC) using your
   `PlatformAccount` provisioning token (`RMD_PLATFORM_TOKEN`). Generates a
   device-local Ed25519 identity key, calls `POST /api/platform/enroll`, stores
   credentials in the encrypted `SettingsStore`, and enables the `rmdd` service
   unattended.
2. **Backend session minting** — When an operator opens a robot in your fleet
   portal, your backend requests a short-lived viewer `sessionToken` scoped to
   that `deviceId`.
3. **Browser embed (`portal.html`)** — Loads `https://reachmy.dev/sdk/rmd-embed.js`
   and calls `ReachMyDevice.mount(...)`. The SDK mounts an isolated iframe with
   `?embed=1&host=<deviceId>&mode=desktop&theme=dark`, waits for `rmd:ready`,
   and delivers `sessionToken` strictly over `postMessage` to the pinned viewer
   origin (never in URL query parameters or `localStorage`).

## 2-Minute Walkthrough

### Step 1 — Enroll a Linux / ROS2 Edge Device

```bash
export RMD_PLATFORM_TOKEN="plat_live_xxxxxxxxxxxxxxxx"
export RMD_SERVER_URL="https://reachmy.dev"   # or your self-hosted control plane
export RMD_DEVICE_NAME="amr-warehouse-04"     # optional (defaults to hostname)

sh examples/oem-kvm-embed/enroll-ros2-edge.sh
```

The script installs `rmdd` (if missing), enrolls the device under your OEM
platform account with zero interactive prompts, and enables the background
service so the unit reconnects automatically across reboots.

### Step 2 — Embed Live KVM + Terminal in Your Portal

Open `examples/oem-kvm-embed/portal.html` (served from your portal origin) and
pass your backend-minted `sessionToken` and enrolled `deviceId` into
`ReachMyDevice.mount(...)`.

```js
const viewer = ReachMyDevice.mount({
  container: "#kvm",
  sessionToken,
  deviceId,
  mode: "desktop", // switch at runtime via viewer.setMode("terminal")
  theme: "dark",   // switch at runtime via viewer.setTheme("light")
  onState: ({ state }) => console.log("KVM state:", state),
  onDisconnect: ({ reason }) => console.warn("Disconnected:", reason),
  onError: (err) => console.error("KVM error:", err),
});
```

### Security Highlights

- **Zero URL secrets**: `sessionToken` is delivered once via `postMessage`
  (`rmd:init`) and kept strictly in WASM memory.
- **Origin pinning**: Both parent (`sdk.js`) and iframe (`apps/web-viewer`)
  enforce strict `event.source` and `event.origin` checks on every message.
- **End-to-end encryption**: Video, audio, and HID input flow directly over
  DTLS-SRTP WebRTC with device-key proof verification.
