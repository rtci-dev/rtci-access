#!/bin/sh
# Enroll a Linux / ROS2 edge device unattended via PlatformAccount provisioning token.
# Usage: RMD_PLATFORM_TOKEN=<token> [RMD_SERVER_URL=https://reachmy.dev] sh enroll-ros2-edge.sh
set -eu

: "${RMD_PLATFORM_TOKEN:?Set RMD_PLATFORM_TOKEN to your PlatformAccount provisioning token}"
SERVER="${RMD_SERVER_URL:-https://reachmy.dev}"
NAME="${RMD_DEVICE_NAME:-$(hostname)}"

# Install rmdd unattended if not already present on PATH or ~/.local/bin.
BIN="$(command -v rtci-accessd 2>/dev/null || command -v rmdd 2>/dev/null || true)"
if [ -z "$BIN" ] && [ -x "$HOME/.local/bin/rmdd" ]; then
  BIN="$HOME/.local/bin/rmdd"
fi
if [ -z "$BIN" ]; then
  curl -fsSL "$SERVER/install.sh" | RMD_SERVICE=0 sh
  BIN="$HOME/.local/bin/rmdd"
fi

# Enroll unattended (zero prompts) and enable/start the background host daemon.
"$BIN" register \
  --enroll-token "$RMD_PLATFORM_TOKEN" \
  --platform-enroll \
  --server "$SERVER" \
  --name "$NAME"
"$BIN" enable
echo "Enrolled ROS2 edge host '$NAME' with $SERVER and started rmdd service."
