// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file target_probe.go
 * @brief Ground-truth ELF header architecture fingerprinting (17 OS/Arch targets) and fileless memfd_create / RAM tmpfs bootstrap generator.
 * @ingroup remoteagent
 */
package remoteagent

import (
	"fmt"
	"strconv"
	"strings"
)

// LoaderKind identifies the fileless or zero-residue execution strategy selected for a remote SSH host.
type LoaderKind string

const (
	// LoaderMemfdPerl uses perl syscall(SYS_memfd_create) + gzip -dc >&$fd + execve("/proc/self/fd/$fd") (100% fileless, zero disk/tmpfs dentry).
	LoaderMemfdPerl LoaderKind = "memfd-perl"
	// LoaderMemfdPython uses python3 os.memfd_create + zlib.decompress + os.execv("/proc/self/fd/$fd") as a <10ms syscall trampoline before Python vanishes.
	LoaderMemfdPython LoaderKind = "memfd-python"
	// LoaderTmpfsSelfUnlink streams .gz into RAM tmpfs (/dev/shm, /run, /tmp) with noexec fallback and immediate unlink(argv[0]) on first instruction.
	LoaderTmpfsSelfUnlink LoaderKind = "tmpfs-self-unlink"
)

// AgentTarget specifies a supported zero-CGO Go cross-compilation target and its Linux SYS_memfd_create syscall number.
type AgentTarget struct {
	GOOS         string
	GOARCH       string
	GOARM        string // "5" for universal ARMv5/v6/v7 compatibility
	GOMIPS       string // "softfloat" for universal MIPS32 FPU & FPU-less OpenWrt SoCs
	GOMIPS64     string // "softfloat" for universal MIPS64 compatibility
	LinuxMemfdNR int    // Linux kernel SYS_memfd_create number (0 on non-Linux)
	TierCore     bool   // true for the 5 high-frequency embedded/server targets bundled into official desktop releases
}

// Key returns the canonical <goos>-<goarch> identifier (e.g. linux-arm64, linux-mipsle).
func (t AgentTarget) Key() string {
	return t.GOOS + "-" + t.GOARCH
}

// ArtifactName returns the release/cache filename (myterm-agent-<goos>-<goarch>.gz).
func (t AgentTarget) ArtifactName() string {
	return "myterm-agent-" + t.Key() + ".gz"
}

// SupportedTargets enumerates all 17 zero-CGO agent OS/CPU architectures supported by myterm.
func SupportedTargets() []AgentTarget {
	return []AgentTarget{
		// Core Tier (5 targets covering >99% of servers, ARM SBCs/FPGAs, RISC-V boards, and OpenWrt routers)
		{GOOS: "linux", GOARCH: "amd64", LinuxMemfdNR: 319, TierCore: true},
		{GOOS: "linux", GOARCH: "arm64", LinuxMemfdNR: 279, TierCore: true},
		{GOOS: "linux", GOARCH: "arm", GOARM: "5", LinuxMemfdNR: 385, TierCore: true},
		{GOOS: "linux", GOARCH: "riscv64", LinuxMemfdNR: 279, TierCore: true},
		{GOOS: "linux", GOARCH: "mipsle", GOMIPS: "softfloat", LinuxMemfdNR: 4354, TierCore: true},

		// Extended Tier (12 additional architectures synthesized offline on demand or fetched from Release cache)
		{GOOS: "linux", GOARCH: "386", LinuxMemfdNR: 356},
		{GOOS: "linux", GOARCH: "mips", GOMIPS: "softfloat", LinuxMemfdNR: 4354},
		{GOOS: "linux", GOARCH: "mips64", GOMIPS64: "softfloat", LinuxMemfdNR: 5314},
		{GOOS: "linux", GOARCH: "mips64le", GOMIPS64: "softfloat", LinuxMemfdNR: 5314},
		{GOOS: "linux", GOARCH: "loong64", LinuxMemfdNR: 279},
		{GOOS: "linux", GOARCH: "ppc64le", LinuxMemfdNR: 360},
		{GOOS: "linux", GOARCH: "ppc64", LinuxMemfdNR: 360},
		{GOOS: "linux", GOARCH: "s390x", LinuxMemfdNR: 350},
		{GOOS: "darwin", GOARCH: "arm64"},
		{GOOS: "darwin", GOARCH: "amd64"},
		{GOOS: "freebsd", GOARCH: "amd64"},
		{GOOS: "freebsd", GOARCH: "arm64"},
	}
}

// LookupTarget finds the canonical AgentTarget metadata for (goos, goarch).
func LookupTarget(goos, goarch string) (AgentTarget, bool) {
	for _, t := range SupportedTargets() {
		if t.GOOS == goos && t.GOARCH == goarch {
			return t, true
		}
	}
	return AgentTarget{}, false
}

// TargetProbeResult captures the remote host's exact ABI and available fileless execution primitives.
type TargetProbeResult struct {
	Target         AgentTarget
	KernelRel      string
	HasPerl        bool
	HasPython3     bool // python3 with Linux os.memfd_create + zlib
	HasPythonZlib  bool // python3 with zlib (available on macOS/FreeBSD/Linux even without memfd_create)
	HasGzip        bool
	HasHead        bool // head -c <bytes> supported
	HasDD          bool // dd fallback when BusyBox head lacks -c
	MemfdCapable   bool
	BestLoader     LoaderKind
}

// BuildTargetProbeCommand returns a single-line, read-only POSIX probe that inspects:
//  1. uname -s, uname -m, uname -r,
//  2. The first 20 bytes of /proc/self/exe or /bin/sh ELF header via od (or hexdump fallback),
//     eliminating uname -m ambiguities (mips big vs little endian, 32-bit userland on 64-bit kernel),
//  3. Presence of perl, python3 (memfd_create and general zlib), gzip, head -c, and dd.
func BuildTargetProbeCommand() string {
	return strings.Join([]string{
		`export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH;`,
		`printf '__MYAG_PROBE__|%s|%s|%s|' "$(uname -s 2>/dev/null)" "$(uname -m 2>/dev/null)" "$(uname -r 2>/dev/null)";`,
		`E=""; for B in /proc/self/exe /bin/sh /usr/bin/env; do [ -r "$B" ] || continue;`,
		`E=$(od -An -tu1 -N20 "$B" 2>/dev/null | tr -s ' \n\t' ' ');`,
		`[ -z "$E" ] && E=$(hexdump -v -n 20 -e '20/1 "%u " "\n"' "$B" 2>/dev/null | tr -s ' \n\t' ' ');`,
		`[ -n "$E" ] && break; done;`,
		`CAPS="";`,
		`command -v perl >/dev/null 2>&1 && CAPS="${CAPS},perl";`,
		`if command -v python3 >/dev/null 2>&1; then`,
		`python3 -c 'import os,zlib' >/dev/null 2>&1 && CAPS="${CAPS},py3";`,
		`python3 -c 'import os,zlib;assert hasattr(os,"memfd_create")' >/dev/null 2>&1 && CAPS="${CAPS},py3mfd";`,
		`fi;`,
		`command -v gzip >/dev/null 2>&1 && CAPS="${CAPS},gzip";`,
		`head -c 1 /dev/null >/dev/null 2>&1 && CAPS="${CAPS},head";`,
		`command -v dd >/dev/null 2>&1 && CAPS="${CAPS},dd";`,
		`printf '%s|%s\n' "$E" "$CAPS"`,
	}, " ")
}

// CanStageTmpfs reports whether the target has at least one exact-byte decompressor pipeline for RAM tmpfs self-unlink execution.
func (r TargetProbeResult) CanStageTmpfs() bool {
	return (r.HasGzip && (r.HasHead || r.HasDD || r.HasPerl)) || r.HasPythonZlib || r.HasPython3
}

// ParseTargetProbeOutput decodes __MYAG_PROBE__|sys|machine|rel|elf_bytes|caps into a verified TargetProbeResult.
func ParseTargetProbeOutput(raw string) (TargetProbeResult, error) {
	var line string
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(strings.TrimRight(l, "\r"))
		if idx := strings.Index(l, "__MYAG_PROBE__|"); idx >= 0 {
			line = l[idx:]
			break
		}
	}
	if line == "" {
		return TargetProbeResult{}, fmt.Errorf("remoteagent: probe marker missing in remote output")
	}

	parts := strings.Split(line, "|")
	if len(parts) < 6 {
		return TargetProbeResult{}, fmt.Errorf("remoteagent: malformed probe response %q", line)
	}

	sysName := strings.ToLower(strings.TrimSpace(parts[1]))
	unameM := strings.ToLower(strings.TrimSpace(parts[2]))
	kernelRel := strings.TrimSpace(parts[3])
	elfFields := strings.Fields(parts[4])
	capsRaw := "," + strings.TrimSpace(parts[5]) + ","

	var goos string
	switch {
	case strings.Contains(sysName, "linux"):
		goos = "linux"
	case strings.Contains(sysName, "darwin"):
		goos = "darwin"
	case strings.Contains(sysName, "freebsd"):
		goos = "freebsd"
	default:
		return TargetProbeResult{}, fmt.Errorf("remoteagent: unsupported remote OS %q", parts[1])
	}

	// 1. Primary ground-truth architecture resolution from 20-byte ELF header (0x7f 'E' 'L' 'F')
	goarch := parseELFHeaderArch(elfFields)

	// 2. Fallback to uname -m (used on macOS Mach-O or when od/hexdump are stripped)
	if goarch == "" {
		goarch = mapUnameMachine(unameM)
	}
	if goarch == "" {
		return TargetProbeResult{}, fmt.Errorf("remoteagent: unrecognized remote CPU architecture %q", parts[2])
	}

	target, ok := LookupTarget(goos, goarch)
	if !ok {
		return TargetProbeResult{}, fmt.Errorf("remoteagent: unsupported target %s/%s", goos, goarch)
	}

	hasPy3Mfd := strings.Contains(capsRaw, ",py3mfd,")
	res := TargetProbeResult{
		Target:        target,
		KernelRel:     kernelRel,
		HasPerl:       strings.Contains(capsRaw, ",perl,"),
		HasPython3:    hasPy3Mfd,
		HasPythonZlib: hasPy3Mfd || strings.Contains(capsRaw, ",py3,"),
		HasGzip:       strings.Contains(capsRaw, ",gzip,"),
		HasHead:       strings.Contains(capsRaw, ",head,"),
		HasDD:         strings.Contains(capsRaw, ",dd,"),
	}

	if goos == "linux" && linuxKernelSupportsMemfd(kernelRel) && target.LinuxMemfdNR > 0 {
		res.MemfdCapable = true
	}

	switch {
	case res.MemfdCapable && res.HasPerl && res.HasGzip:
		res.BestLoader = LoaderMemfdPerl
	case res.MemfdCapable && res.HasPython3:
		res.BestLoader = LoaderMemfdPython
	case res.CanStageTmpfs():
		res.BestLoader = LoaderTmpfsSelfUnlink
	default:
		return TargetProbeResult{}, fmt.Errorf("remoteagent: target %s lacks perl/python3 memfd loader and gzip/tmpfs stager", target.Key())
	}

	return res, nil
}

// parseELFHeaderArch decodes the 20-byte ELF header (EI_CLASS, EI_DATA, e_machine) into an exact Go GOARCH.
func parseELFHeaderArch(fields []string) string {
	if len(fields) < 20 {
		return ""
	}
	var b [20]byte
	for i := 0; i < 20; i++ {
		v, err := strconv.Atoi(fields[i])
		if err != nil || v < 0 || v > 255 {
			return ""
		}
		b[i] = byte(v)
	}
	// Verify ELF magic: 0x7f 'E' 'L' 'F' (127, 69, 76, 70)
	if b[0] != 0x7f || b[1] != 'E' || b[2] != 'L' || b[3] != 'F' {
		return ""
	}
	eiClass := b[4] // 1 = 32-bit, 2 = 64-bit
	eiData := b[5]  // 1 = Little-Endian, 2 = Big-Endian
	var eMachine uint16
	if eiData == 1 {
		eMachine = uint16(b[18]) | (uint16(b[19]) << 8)
	} else if eiData == 2 {
		eMachine = (uint16(b[18]) << 8) | uint16(b[19])
	} else {
		return ""
	}

	switch eMachine {
	case 62: // EM_X86_64
		return "amd64"
	case 3: // EM_386
		return "386"
	case 183: // EM_AARCH64
		return "arm64"
	case 40: // EM_ARM
		return "arm"
	case 243: // EM_RISCV
		if eiClass == 2 {
			return "riscv64"
		}
	case 8: // EM_MIPS
		if eiClass == 2 {
			if eiData == 1 {
				return "mips64le"
			}
			return "mips64"
		}
		if eiData == 1 {
			return "mipsle"
		}
		return "mips"
	case 258: // EM_LOONGARCH
		if eiClass == 2 {
			return "loong64"
		}
	case 21: // EM_PPC64
		if eiData == 1 {
			return "ppc64le"
		}
		return "ppc64"
	case 22: // EM_S390
		if eiClass == 2 {
			return "s390x"
		}
	}
	return ""
}

func mapUnameMachine(m string) string {
	switch m {
	case "x86_64", "amd64":
		return "amd64"
	case "i386", "i486", "i586", "i686", "x86":
		return "386"
	case "aarch64", "arm64":
		return "arm64"
	case "armv5l", "armv6l", "armv7l", "armv8l", "arm", "armhf", "armel":
		return "arm"
	case "riscv64":
		return "riscv64"
	case "mipsel", "mipsle":
		return "mipsle"
	case "mips":
		return "mips"
	case "mips64el", "mips64le":
		return "mips64le"
	case "mips64":
		return "mips64"
	case "loongarch64", "loong64":
		return "loong64"
	case "ppc64le":
		return "ppc64le"
	case "ppc64":
		return "ppc64"
	case "s390x":
		return "s390x"
	default:
		return ""
	}
}

// linuxKernelSupportsMemfd returns true for Linux >= 3.17 (when SYS_memfd_create entered mainline).
func linuxKernelSupportsMemfd(rel string) bool {
	if rel == "" {
		return true
	}
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return true
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i := 0; i < len(minStr); i++ {
		if minStr[i] < '0' || minStr[i] > '9' {
			minStr = minStr[:i]
			break
		}
	}
	minV, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return true
	}
	return maj > 3 || (maj == 3 && minV >= 17)
}

func buildTmpfsPayloadExtractSnippet(probe TargetProbeResult, gzSize int) (string, error) {
	switch {
	case probe.HasGzip && probe.HasHead:
		return fmt.Sprintf(`head -c %d | gzip -dc > "$T" 2>/dev/null`, gzSize), nil
	case probe.HasPythonZlib || probe.HasPython3:
		return fmt.Sprintf(
			`python3 -c 'import os,zlib,sys;r=%d;c=[]`+"\n"+
				`while r>0:`+"\n"+
				` b=os.read(0,min(65536,r))`+"\n"+
				` if not b:sys.exit(2)`+"\n"+
				` c.append(b);r-=len(b)`+"\n"+
				`with open(sys.argv[1],"wb") as f:f.write(zlib.decompress(b"".join(c),47))' "$T" 2>/dev/null`,
			gzSize,
		), nil
	case probe.HasGzip && probe.HasPerl:
		return fmt.Sprintf(
			`perl -e 'binmode STDIN;binmode STDOUT;$r=%d;while($r>0){$n=sysread(STDIN,$b,$r>32768?32768:$r);die unless $n;$r-=$n;syswrite(STDOUT,$b,$n)}' | gzip -dc > "$T" 2>/dev/null`,
			gzSize,
		), nil
	case probe.HasGzip && probe.HasDD:
		return fmt.Sprintf(`dd bs=1 count=%d 2>/dev/null | gzip -dc > "$T" 2>/dev/null`, gzSize), nil
	default:
		return "", fmt.Errorf("remoteagent: target %s lacks head/python3/perl/dd stager for tmpfs loader", probe.Target.Key())
	}
}

// BuildFilelessBootstrapCommand constructs the remote ExecStream bootstrap command for probe.BestLoader.
// It consumes exact gzSize compressed bytes from stdin, executes myterm-agent in memory (memfd_create or unlinked tmpfs),
// and hands the remaining live stdin/stdout stream directly to myterm-agent.
func BuildFilelessBootstrapCommand(probe TargetProbeResult, gzSize int, useSudo bool) (string, error) {
	if gzSize <= 0 {
		return "", fmt.Errorf("remoteagent: invalid compressed payload size %d", gzSize)
	}
	sudoPfx := ""
	if useSudo {
		sudoPfx = "sudo -n "
	}

	switch probe.BestLoader {
	case LoaderMemfdPerl:
		// Zero-disk Linux SYS_memfd_create via Perl scalar syscall + streaming gzip -dc >&$f + in-place execve.
		script := fmt.Sprintf(
			`$nm="myterm";$f=syscall(%d,$nm,0);die "mfd:$!" if $f<0;`+
				`open(G,"|-","gzip -dc >&$f")||die "gz:$!";binmode STDIN;binmode G;`+
				`$r=%d;while($r>0){$n=sysread(STDIN,$b,$r>32768?32768:$r);die "eof" unless $n;$r-=$n;syswrite(G,$b,$n)}`+
				`close(G)||die "gzclose";$ENV{MYTERM_EXEC_MODE}="memfd-perl";exec{"/proc/self/fd/$f"}"myterm-agent"`,
			probe.Target.LinuxMemfdNR, gzSize,
		)
		return fmt.Sprintf(`exec %sperl -e '%s'`, sudoPfx, script), nil

	case LoaderMemfdPython:
		// Zero-disk Linux os.memfd_create + in-memory zlib.decompress trampoline; Python immediately vanishes via os.execv.
		py := strings.Join([]string{
			fmt.Sprintf(`import os,zlib;r=%d;c=[]`, gzSize),
			`while r>0:`,
			` b=os.read(0,min(65536,r))`,
			` if not b:raise SystemExit(2)`,
			` c.append(b);r-=len(b)`,
			`f=os.memfd_create("myterm",0);os.write(f,zlib.decompress(b"".join(c),47))`,
			`os.environ["MYTERM_EXEC_MODE"]="memfd-python"`,
			`os.execv(f"/proc/self/fd/{f}",["myterm-agent"])`,
		}, "\n")
		qPy := "'" + strings.ReplaceAll(py, "'", `'\''`) + "'"
		return fmt.Sprintf(`exec %spython3 -c %s`, sudoPfx, qPy), nil

	case LoaderTmpfsSelfUnlink:
		// Pure BusyBox / POSIX /bin/sh RAM-first tmpfs loader with noexec directory failover (without re-reading stdin)
		// and immediate syscall.Unlink(argv[0]) on the agent's first instruction.
		extractCmd, err := buildTmpfsPayloadExtractSnippet(probe, gzSize)
		if err != nil {
			return "", err
		}
		inner := fmt.Sprintf(
			`umask 077; P=""; TD=""; `+
				`for D in /dev/shm "/run/user/$(id -u 2>/dev/null)" /run /tmp "$HOME"; do `+
				`[ -n "$D" ] && [ -d "$D" ] && [ -w "$D" ] || continue; `+
				`ND=$(mktemp -d "$D/.myterm_ag.XXXXXX" 2>/dev/null) || continue; `+
				`T="$ND/ag"; `+
				`if [ -z "$P" ]; then `+
				`%s || { rm -rf "$ND" 2>/dev/null; exit 126; }; P="$T"; TD="$ND"; `+
				`else `+
				`mv -f "$P" "$T" 2>/dev/null || cp -f "$P" "$T" 2>/dev/null || { rmdir "$ND" 2>/dev/null; continue; }; `+
				`[ "$TD" != "$ND" ] && rm -rf "$TD" 2>/dev/null; P="$T"; TD="$ND"; `+
				`fi; `+
				`chmod 700 "$P" 2>/dev/null; `+
				`("$P" --probe) >/dev/null 2>&1 && MYTERM_EXEC_MODE="tmpfs-unlinked" MYTERM_SELF_RMDIR="$TD" exec "$P" --self-unlink; `+
				`done; `+
				`[ -n "$TD" ] && rm -rf "$TD" 2>/dev/null; exit 127`,
			extractCmd,
		)
		if useSudo {
			qInner := "'" + strings.ReplaceAll(inner, "'", `'\''`) + "'"
			return "exec sudo -n sh -c " + qInner, nil
		}
		return inner, nil

	default:
		return "", fmt.Errorf("remoteagent: unsupported loader %q", probe.BestLoader)
	}
}
