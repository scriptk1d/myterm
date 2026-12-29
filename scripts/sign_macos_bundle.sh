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
  # 1. Sign any nested dynamic libraries / bundles inside Frameworks, Resources, or PlugIns first
  #    without overriding their library identifiers.
  for sub in Frameworks Resources PlugIns; do
    if [ -d "$APP_PATH/Contents/$sub" ]; then
      find "$APP_PATH/Contents/$sub" -type f \( -name "*.dylib" -o -name "*.so" \) | while IFS= read -r nested_bin; do
        codesign --force --sign - "$nested_bin"
      done
    fi
  done

  # 2. Sign the outer .app bundle with an explicit identifier-only designated requirement (csreq)
  #    instead of the default per-build CDHash, so macOS TCC (Screen Recording & Accessibility)
  #    grants survive future myterm.app updates without silently breaking.
  codesign --force --sign - \
    --identifier "$BUNDLE_ID" \
    -r="designated => identifier \"${BUNDLE_ID}\"" \
    "$APP_PATH"
else
  for sub in Frameworks Resources PlugIns; do
    if [ -d "$APP_PATH/Contents/$sub" ]; then
      find "$APP_PATH/Contents/$sub" -type f \( -name "*.dylib" -o -name "*.so" \) | while IFS= read -r nested_bin; do
        codesign --force --sign "$IDENTITY" --options runtime --timestamp "$nested_bin"
      done
    fi
  done
  codesign --force --sign "$IDENTITY" \
    --options runtime \
    --timestamp \
    "$APP_PATH"
fi
