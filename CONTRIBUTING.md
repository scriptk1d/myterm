# Contributing to myterm

Thank you for your interest in contributing to **myterm**!

## Core Engineering Principles

1. **100% Pure-Go, Zero-CGO (`CGO_ENABLED=0`)**: All Go packages in `myterm` must compile and pass tests with `CGO_ENABLED=0` across Linux, Windows, and macOS. Do not introduce CGO dependencies into `myterm`.
2. **Standalone C11 `mydesk-c/`**: Changes inside `mydesk-c/` must remain zero-dependency C11 (`-std=c11 -O2 -Wall -Wextra -Werror`) and pass `make -C mydesk-c test`.
3. **Cross-Platform & Responsive UI**: Test UI changes with `ui.NewTester` and avoid rigid layouts that overflow narrow sidebars or high-DPI zoom levels. Keep 4-locale i18n (`en`, `zh-CN`, `zh-TW`, `ja`) consistent for user-facing strings.
4. **Never Commit `dist/` or Local Artifacts**: Keep build outputs in `dist/` and `mydesk-c/build/` out of commits.

## Development Setup

### Prerequisites

- **Go 1.27+**
- **Clang** (or GCC) + `make` if working on `mydesk-c/`

### Build & Test Commands

```bash
# Build myterm binary (zero CGO)
./build.sh

# Run static analysis
CGO_ENABLED=0 go vet ./...

# Run full Go test suite with race detector
go test -race -count=1 -timeout 300s ./...

# Run standalone C11 mydeskd tests
make -C mydesk-c test

# Cross-compile remote agents (optional verification)
CGO_ENABLED=0 go run ./scripts/build_agents.go -tier all -out /tmp/myterm-agents
```

## Pull Request Workflow

1. Fork the repository and create a topic branch from `main`.
2. Make focused, well-tested changes following existing package conventions.
3. Verify `CGO_ENABLED=0 go vet ./...` and `go test -race -count=1 ./...` pass.
4. Open a Pull Request using the PR template and ensure all CI checks pass.

## Licensing

By contributing, you agree that your contributions will be licensed under the repository's multi-license terms in [`LICENSE`](./LICENSE) (**MIT License** and **MIT + NO CLAUDE License `MITNC-1.0`**, SPDX: `MIT AND LicenseRef-MITNC-1.0`).
