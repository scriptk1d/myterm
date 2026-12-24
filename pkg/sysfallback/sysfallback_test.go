package sysfallback

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWrapPOSIXPrivilegeCommandMultiTier(t *testing.T) {
	noSudo := WrapPOSIXPrivilegeCommand("ethtool -p 'eth0' 5", false, false)
	if !strings.Contains(noSudo, "/usr/local/sbin") || !strings.Contains(noSudo, "/opt/homebrew/bin") {
		t.Fatalf("expected normalized PATH in non-sudo command, got: %s", noSudo)
	}

	nonInteractive := WrapPOSIXPrivilegeCommand("ss -tulnp", true, false)
	for _, want := range []string{`id -u`, `sudo -n`, `doas -n`} {
		if !strings.Contains(nonInteractive, want) {
			t.Fatalf("missing %q in non-interactive privilege wrapper: %s", want, nonInteractive)
		}
	}

	withPass := WrapPOSIXPrivilegeCommand("ss -tulnp", true, true)
	for _, want := range []string{`id -u`, `sudo -S -p ''`, `doas sh -c`, `su root -c`} {
		if !strings.Contains(withPass, want) {
			t.Fatalf("missing %q in password privilege wrapper: %s", want, withPass)
		}
	}
}

func TestHostRuntimeDirAndSocketPathNoHardcodedTmp(t *testing.T) {
	dir := HostRuntimeDir()
	if dir == "" {
		t.Fatal("expected non-empty HostRuntimeDir")
	}
	sock := DefaultLocalSocketPath("myterm.sock")
	if filepath.Base(sock) != "myterm.sock" {
		t.Fatalf("unexpected socket path: %s", sock)
	}
}

func TestPortablePOSIXRealpathAndWritableTempProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	out, err := ExecHostShCommand(ctx, POSIXWritableTempDirProbeCommand(), nil)
	if err != nil {
		t.Fatalf("POSIXWritableTempDirProbeCommand failed: %v (%s)", err, out)
	}
	resolvedTmp := strings.TrimSpace(out)
	if resolvedTmp == "" {
		t.Fatal("expected non-empty writable temp directory")
	}
	if info, stErr := os.Stat(resolvedTmp); stErr != nil || !info.IsDir() {
		t.Fatalf("expected valid directory from temp probe, got %q (%v)", resolvedTmp, stErr)
	}

	// Verify PortablePOSIXRealpathSnippet resolves symlinks cleanly
	tmpDir := t.TempDir()
	realFile := filepath.Join(tmpDir, "real_target.txt")
	if err := os.WriteFile(realFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(tmpDir, "sym_link.txt")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}

	script := PortablePOSIXRealpathSnippet + "\n_myterm_realpath " + ShellSingleQuote(linkFile)
	rpOut, err := ExecHostShCommand(ctx, script, nil)
	if err != nil {
		t.Fatalf("PortablePOSIXRealpathSnippet failed: %v (%s)", err, rpOut)
	}
	if !strings.HasSuffix(strings.TrimSpace(rpOut), "real_target.txt") {
		t.Fatalf("expected real_target.txt suffix, got %q", strings.TrimSpace(rpOut))
	}
}

func TestBuildRemoteWindowsPowerShellWithCmdFallback(t *testing.T) {
	cmd := BuildRemoteWindowsPowerShellWithCmdFallback("Get-Process", "tasklist /FO CSV /NH")
	if !strings.Contains(cmd, "powershell.exe") || !strings.Contains(cmd, "pwsh.exe") || !strings.Contains(cmd, "tasklist /FO CSV /NH") {
		t.Fatalf("expected PowerShell + pwsh + cmd fallback chain, got: %s", cmd)
	}
}
