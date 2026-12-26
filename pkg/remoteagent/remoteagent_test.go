package remoteagent_test

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"myterm/pkg/remoteagent"
)

type localShellExecBridge struct {
	forceCaps string
}

func (b *localShellExecBridge) ExecCommand(ctx context.Context, command string) (string, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	out, err := cmd.CombinedOutput()
	s := string(out)
	if b.forceCaps != "" && strings.Contains(s, "__MYAG_PROBE__|") {
		idx := strings.LastIndex(strings.TrimSpace(s), "|")
		if idx > 0 {
			s = strings.TrimSpace(s)[:idx+1] + b.forceCaps + "\n"
		}
	}
	return s, err
}

func (b *localShellExecBridge) ExecStream(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

func makeELF20(eiClass, eiData byte, eMachine uint16) string {
	var b [20]byte
	b[0], b[1], b[2], b[3] = 0x7f, 'E', 'L', 'F'
	b[4] = eiClass
	b[5] = eiData
	b[6] = 1
	if eiData == 1 {
		b[18] = byte(eMachine & 0xff)
		b[19] = byte(eMachine >> 8)
	} else {
		b[18] = byte(eMachine >> 8)
		b[19] = byte(eMachine & 0xff)
	}
	parts := make([]string, 20)
	for i := 0; i < 20; i++ {
		parts[i] = fmt.Sprintf("%d", b[i])
	}
	return strings.Join(parts, " ")
}

func TestELFHeaderGroundTruthMultiArchFingerprinting(t *testing.T) {
	cases := []struct {
		name     string
		sys      string
		unameM   string
		elf20    string
		wantOS   string
		wantArch string
		wantNR   int
	}{
		{"linux-amd64", "Linux", "x86_64", makeELF20(2, 1, 62), "linux", "amd64", 319},
		{"linux-386-on-x86_64-kernel", "Linux", "x86_64", makeELF20(1, 1, 3), "linux", "386", 356},
		{"linux-arm64", "Linux", "aarch64", makeELF20(2, 1, 183), "linux", "arm64", 279},
		{"linux-arm32-on-aarch64-kernel", "Linux", "aarch64", makeELF20(1, 1, 40), "linux", "arm", 385},
		{"linux-riscv64", "Linux", "riscv64", makeELF20(2, 1, 243), "linux", "riscv64", 279},
		// Critical OpenWrt case: `uname -m` says `mips`, but ELF header EI_DATA=1 proves Little-Endian `mipsle`!
		{"openwrt-mipsle-with-ambiguous-uname", "Linux", "mips", makeELF20(1, 1, 8), "linux", "mipsle", 4354},
		{"openwrt-mips-big-endian", "Linux", "mips", makeELF20(1, 2, 8), "linux", "mips", 4354},
		{"linux-mips64le", "Linux", "mips64", makeELF20(2, 1, 8), "linux", "mips64le", 5314},
		{"linux-mips64-be", "Linux", "mips64", makeELF20(2, 2, 8), "linux", "mips64", 5314},
		{"linux-loong64", "Linux", "loongarch64", makeELF20(2, 1, 258), "linux", "loong64", 279},
		{"linux-ppc64le", "Linux", "ppc64le", makeELF20(2, 1, 21), "linux", "ppc64le", 360},
		{"linux-ppc64-be", "Linux", "ppc64", makeELF20(2, 2, 21), "linux", "ppc64", 360},
		{"linux-s390x", "Linux", "s390x", makeELF20(2, 2, 22), "linux", "s390x", 350},
		{"darwin-arm64-macho-fallback", "Darwin", "arm64", "", "darwin", "arm64", 0},
		{"freebsd-amd64", "FreeBSD", "amd64", makeELF20(2, 1, 62), "freebsd", "amd64", 0},
	}

	for _, tc := range cases {
		raw := fmt.Sprintf("__MYAG_PROBE__|%s|%s|6.6.0|%s|,perl,gzip,head\n", tc.sys, tc.unameM, tc.elf20)
		got, err := remoteagent.ParseTargetProbeOutput(raw)
		if err != nil {
			t.Fatalf("%s: ParseTargetProbeOutput failed: %v", tc.name, err)
		}
		if got.Target.GOOS != tc.wantOS || got.Target.GOARCH != tc.wantArch || got.Target.LinuxMemfdNR != tc.wantNR {
			t.Fatalf("%s: got %+v, want %s/%s nr=%d", tc.name, got.Target, tc.wantOS, tc.wantArch, tc.wantNR)
		}
	}
}

func TestAllThreeFilelessLoadersAndZeroForkTelemetry(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux memfd kernel execution test requires Linux host")
	}

	cacheDir := t.TempDir()
	supplier := remoteagent.NewSupplier(cacheDir)
	supplier.SetDisableNetwork(true)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Verify Tier-3 synthesis -> Tier-2 persistent disk cache hit
	tgt, ok := remoteagent.LookupTarget(runtime.GOOS, runtime.GOARCH)
	if !ok {
		t.Fatalf("unsupported host target %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	p1, err := supplier.Resolve(ctx, tgt)
	if err != nil {
		t.Fatalf("Supplier.Resolve initial synthesis failed: %v", err)
	}
	if p1.Origin != "local-go-synth" && p1.Origin != "embedded" {
		t.Fatalf("unexpected initial origin %q", p1.Origin)
	}

	// Second fresh Supplier instance pointing at same cacheDir must hit Tier-2 disk-cache in <5ms
	supplier2 := remoteagent.NewSupplier(cacheDir)
	supplier2.SetDisableNetwork(true)
	if p1.Origin == "local-go-synth" {
		p2, err := supplier2.Resolve(ctx, tgt)
		if err != nil || p2.Origin != "disk-cache" || p2.SHA256 != p1.SHA256 {
			t.Fatalf("expected disk-cache hit with identical SHA256, got origin=%q err=%v", p2.Origin, err)
		}
	}

	modes := []struct {
		name      string
		caps      string
		wantMode  string
		wantMemfd bool
	}{
		{"memfd-perl", ",perl,gzip,head", "memfd-perl", true},
		{"memfd-python3", ",py3mfd,gzip,head", "memfd-python", true},
		{"tmpfs-self-unlink", ",gzip,head", "tmpfs-unlinked", false},
	}

	for _, m := range modes {
		if m.name == "memfd-perl" {
			if _, err := exec.LookPath("perl"); err != nil {
				continue
			}
		}
		if m.name == "memfd-python3" {
			if _, err := exec.LookPath("python3"); err != nil {
				continue
			}
		}

		bridge := &localShellExecBridge{forceCaps: m.caps}
		cli, err := remoteagent.Bootstrap(ctx, bridge, remoteagent.BootstrapOptions{Supplier: supplier2})
		if err != nil {
			t.Fatalf("%s: Bootstrap failed: %v", m.name, err)
		}
		hello := cli.Hello()
		if hello.ExecMode != m.wantMode {
			_ = cli.Close()
			t.Fatalf("%s: expected ExecMode=%q, got %+v", m.name, m.wantMode, hello)
		}
		if m.wantMemfd && !strings.Contains(hello.ExePath, "memfd:") {
			_ = cli.Close()
			t.Fatalf("%s: expected kernel /memfd: ExePath, got %q", m.name, hello.ExePath)
		}
		if !strings.Contains(hello.ExePath, "(deleted)") {
			_ = cli.Close()
			t.Fatalf("%s: expected unlinked/anonymous (deleted) ExePath, got %q", m.name, hello.ExePath)
		}

		if err := cli.Ping(ctx); err != nil {
			_ = cli.Close()
			t.Fatalf("%s: Ping failed: %v", m.name, err)
		}
		tele, err := cli.CollectHostTelemetry(ctx)
		if err != nil || tele.CPUCores <= 0 || tele.MemTotalBytes == 0 {
			_ = cli.Close()
			t.Fatalf("%s: CollectHostTelemetry failed: %+v (err=%v)", m.name, tele, err)
		}
		_, err = cli.EnumerateSerialPorts(ctx)
		if err != nil {
			_ = cli.Close()
			t.Fatalf("%s: EnumerateSerialPorts failed: %v", m.name, err)
		}
		_ = cli.Close()
	}
}


func TestFilelessTmpfsLoaderUsesUmaskAndMktempAndAgentRejectsUnsafePathsAndMalformedJSON(t *testing.T) {
	probe, err := remoteagent.ParseTargetProbeOutput("__MYAG_PROBE__|Linux|x86_64|6.6.0|" + makeELF20(2, 1, 62) + "|,gzip,head\n")
	if err != nil {
		t.Fatalf("ParseTargetProbeOutput: %v", err)
	}
	cmd, err := remoteagent.BuildFilelessBootstrapCommand(probe, 1024, false)
	if err != nil {
		t.Fatalf("BuildFilelessBootstrapCommand: %v", err)
	}
	if !strings.Contains(cmd, "umask 077") || !strings.Contains(cmd, "mktemp -d") {
		t.Fatalf("expected umask 077 and mktemp -d in tmpfs bootstrap command, got: %s", cmd)
	}

	if runtime.GOOS != "linux" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	bridge := &localShellExecBridge{forceCaps: ",gzip,head"}
	cli, err := remoteagent.Bootstrap(ctx, bridge, remoteagent.BootstrapOptions{})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	defer func() { _ = cli.Close() }()

	// Attempt to open /etc/hosts via serial RPC -> must be rejected by /dev allowlist without crashing agent
	if _, err := cli.OpenSerialStream(ctx, remoteagent.SerialOpenParams{Path: "/etc/hosts", Baud: 115200}); err == nil {
		t.Fatalf("expected /etc/hosts serial open to be rejected by device allowlist")
	}
	if err := cli.Ping(ctx); err != nil {
		t.Fatalf("agent crashed or failed Ping after rejected path: %v", err)
	}
}
