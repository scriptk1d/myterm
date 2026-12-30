# Flatpak & Flathub Publishing Guide

This guide documents how `myterm` is packaged as a Flatpak (`io.github.scriptk1d.myterm`), how to build and lint it locally, and how to submit it to Flathub.

## Packaging Layout

- `packaging/flatpak/io.github.scriptk1d.myterm.yml`: Flathub submission manifest (pinned Git tag + commit SHA + offline `go-modules.json`).
- `packaging/flatpak/io.github.scriptk1d.myterm.local.yml`: Local / CI working-tree manifest for building `.flatpak` bundles from the current checkout.
- `packaging/flatpak/io.github.scriptk1d.myterm.desktop`: Freedesktop desktop entry (`Icon=io.github.scriptk1d.myterm`, `Exec=myterm %U`).
- `packaging/flatpak/io.github.scriptk1d.myterm.metainfo.xml`: AppStream 1.0 MetaInfo metadata validated by `appstreamcli` and `flatpak-builder-lint`.
- `packaging/flatpak/flathub.json`: Target architecture filter (`x86_64`, `aarch64`).
- `packaging/flatpak/go-modules.json`: Offline Go module cache manifest generated from `go.mod` / `go.sum` by `scripts/gen_flatpak_sources.go`.

## Runtime Behavior Inside Flatpak

- **Host shell integration**: Local terminal sessions automatically detect the Flatpak sandbox (`$FLATPAK_ID` / `/.flatpak-info`) and launch the user's host login shell through `flatpak-spawn --host`. Set `MYTERM_FLATPAK_SANDBOX_SHELL=1` to run inside the sandbox instead.
- **In-app updater guard**: Self-update binary replacement is disabled inside Flatpak; the About dialog displays `flatpak update io.github.scriptk1d.myterm`.
- **Vulkan GPU acceleration**: Linux renderer initialization scans Flatpak GL extension Vulkan ICD directories (`/usr/lib/{x86_64,aarch64}-linux-gnu/GL/vulkan/icd.d`) before falling back to Cairo.
- **Optional USB/Serial UART access**: The default manifest omits `--device=all` to keep Flathub permissions minimal. Users who need local `/dev/ttyUSB*` or `/dev/ttyACM*` serial ports can grant device access explicitly:

```bash
flatpak override --user --device=all io.github.scriptk1d.myterm
```

## Regenerating Offline Go Module Sources

Whenever `go.mod` or `go.sum` changes, regenerate `packaging/flatpak/go-modules.json`:

```bash
go run ./scripts/gen_flatpak_sources.go -out packaging/flatpak/go-modules.json
```

## Local Build & Flathub Linter Verification

1. Install the GNOME 51 runtime, SDK, Go SDK extension, and `org.flatpak.Builder`:

```bash
flatpak remote-add --if-not-exists --user flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak install --user flathub \
  org.gnome.Platform//51 \
  org.gnome.Sdk//51 \
  org.freedesktop.Sdk.Extension.golang//26.08 \
  org.flatpak.Builder
```

2. Build and install locally from the working tree:

```bash
flatpak run org.flatpak.Builder \
  --user --install --force-clean \
  --repo=flatpak-repo \
  flatpak-build-dir \
  packaging/flatpak/io.github.scriptk1d.myterm.local.yml
```

3. Run Flathub's official manifest and repository linters:

```bash
flatpak run --command=flatpak-builder-lint org.flatpak.Builder manifest packaging/flatpak/io.github.scriptk1d.myterm.yml
flatpak run --command=flatpak-builder-lint org.flatpak.Builder repo flatpak-repo
```

4. Launch and test:

```bash
flatpak run io.github.scriptk1d.myterm
```

5. Export a single-file `.flatpak` bundle:

```bash
flatpak build-bundle flatpak-repo myterm-v<version>-linux-amd64.flatpak io.github.scriptk1d.myterm
```

## Submitting to Flathub

1. Tag and publish a stable GitHub release (for example `v2.3.6`) that includes the updated `packaging/flatpak/` files, then update `tag`, `commit`, and `<releases>` in `io.github.scriptk1d.myterm.yml` and `io.github.scriptk1d.myterm.metainfo.xml`.
2. Fork `https://github.com/flathub/flathub` and create a branch from `new-pr` (not `master`):

```bash
git clone --branch=new-pr https://github.com/<your-user>/flathub.git
cd flathub
git checkout -b io.github.scriptk1d.myterm
```

3. Copy `io.github.scriptk1d.myterm.yml`, `go-modules.json`, and `flathub.json` into the root of that branch, commit, push, and open a Pull Request against `flathub/flathub`'s `new-pr` branch.
4. **Reviewer notes to include in your PR description**:
   - **License**: `myterm` is source-available under `MIT AND LicenseRef-MITNC-1.0` (declared in AppStream as `LicenseRef-proprietary=https://github.com/scriptk1d/myterm/blob/main/LICENSE` per Flathub's MetaInfo guidelines).
   - **Sandbox permissions**: `--talk-name=org.freedesktop.Flatpak` is required as a terminal emulator to spawn the user's host shell via `flatpak-spawn --host`, and `--talk-name=org.freedesktop.secrets` is used for encrypted credential storage.
   - **App ID verification**: Because the App ID `io.github.scriptk1d.myterm` matches the GitHub repository owner (`scriptk1d`), you can verify ownership directly in the Flathub publisher dashboard after merge.
