#!/bin/sh
# MIT AND LicenseRef-MITNC-1.0
# Copyright (c) 2026 scriptk1d
set -eu

EXPECTED_VERSION="2.4.3-beta.10"

if [ ! -f "go.mod" ]; then
    echo "ERROR: go.mod not found in $(pwd). Run this script from the myterm root directory." >&2
    exit 1
fi

if [ -f "myterm/go.mod" ]; then
    echo "WARNING: Nested extraction detected at ./myterm/go.mod!" >&2
    echo "WARNING: You extracted myterm_full_source.zip inside an existing myterm/ directory." >&2
    echo "WARNING: Extract the zip to a clean folder or parent directory before building." >&2
    exit 2
fi

OUT_BIN="myterm"
if [ -f "$OUT_BIN" ]; then
    echo "Removing stale binary: $OUT_BIN"
    rm -f "$OUT_BIN"
fi

echo "Building myterm v${EXPECTED_VERSION} (CGO_ENABLED=0)..."
CGO_ENABLED=0 go build -trimpath -o "$OUT_BIN" .

echo "Built myterm v${EXPECTED_VERSION} successfully -> $(pwd)/$OUT_BIN"
