#!/usr/bin/env sh
# SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
set -eu

APP_PATH="${1:-}"
if [ -z "$APP_PATH" ]; then
  echo "usage: sign_macos_bundle.sh <path-to-app-bundle>" >&2
  exit 1
fi

# When cross-building off macOS without Apple codesign, leave linker signature untouched.
if [ "$(uname -s)" != "Darwin" ] || ! command -v codesign >/dev/null 2>&1; then
  exit 0
fi

IDENTITY="${MYTERM_MACOS_SIGN_IDENTITY:--}"
BUNDLE_ID="io.github.scriptk1d.myterm"

if [ "$IDENTITY" = "-" ]; then
  # Default ad-hoc signing (`codesign -s -`) pins the designated requirement (csreq) to the
  # binary's per-build CDHash, causing macOS TCC (Screen Recording & Accessibility) to silently
  # deny updated builds even while System Settings still displays the toggle as ON.
  # Pinning the designated requirement to the bundle identifier keeps TCC grants stable across updates.
  codesign --force --deep --sign - \
    --identifier "$BUNDLE_ID" \
    -r="designated => identifier \"${BUNDLE_ID}\"" \
    "$APP_PATH"
else
  codesign --force --deep --sign "$IDENTITY" \
    --options runtime \
    --timestamp \
    "$APP_PATH"
fi
