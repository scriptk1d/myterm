/**
 * @file pathsec.go
 * @brief Cross-platform path traversal confinement, symlink escape prevention, filename sanitization,
 *        terminal ANSI/OSC escape stripping, and shell-safe path/directory command builders.
 * @ingroup sysfallback
 */
package sysfallback

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// ErrUnsafeFileName indicates that an untrusted remote or archive entry name contains path separators,
// traversal tokens, control characters, or OS-reserved device identifiers.
var ErrUnsafeFileName = errors.New("security: unsafe or traversal file name rejected")

// ErrPathEscapesRoot indicates that a candidate relative path or symlink target escapes the confined root directory.
var ErrPathEscapesRoot = errors.New("security: path or symlink target escapes confined root directory")

// IsWindowsReservedDeviceName reports whether base (with or without extension) matches a Windows DOS device name
// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`).
func IsWindowsReservedDeviceName(base string) bool {
	stem := strings.TrimSpace(base)
	stem = strings.TrimRight(stem, ". ")
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	up := strings.ToUpper(strings.TrimSpace(stem))
	switch up {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(up) == 4 && (strings.HasPrefix(up, "COM") || strings.HasPrefix(up, "LPT")) {
		d := up[3]
		if d >= '1' && d <= '9' {
			return true
		}
	}
	return false
}

// SanitizeSingleFileName validates that raw is strictly a single safe directory entry name
// with zero path separators (`/`, `\`), zero drive colons (`:`), zero traversal segments (`.`, `..`),
// zero ASCII control characters, and zero Windows reserved device names.
func SanitizeSingleFileName(raw string) (string, error) {
	if raw == "" || !utf8.ValidString(raw) {
		return "", ErrUnsafeFileName
	}
	for _, r := range raw {
		if r < 32 || r == 0x7f || r == '/' || r == '\\' || r == ':' {
			return "", fmt.Errorf("%w: %q", ErrUnsafeFileName, raw)
		}
	}
	trimmed := strings.TrimRight(strings.TrimSpace(raw), ". ")
	if trimmed == "" || raw == "." || raw == ".." || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("%w: %q", ErrUnsafeFileName, raw)
	}
	if IsWindowsReservedDeviceName(raw) || IsWindowsReservedDeviceName(trimmed) {
		return "", fmt.Errorf("%w (reserved device): %q", ErrUnsafeFileName, raw)
	}
	return raw, nil
}

// CoerceSafeSingleFileName converts an untrusted remote filename (such as a ZModem or multipart upload header)
// into a strictly safe single base filename, falling back to fallbackName if the input is empty or reserved.
func CoerceSafeSingleFileName(raw, fallbackName string) string {
	norm := strings.ReplaceAll(raw, "\\", "/")
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		norm = norm[idx+1:]
	}
	// Strip any leading drive prefix like "C:evil.exe"
	if colon := strings.LastIndexByte(norm, ':'); colon >= 0 {
		norm = norm[colon+1:]
	}
	var b strings.Builder
	for _, r := range norm {
		switch {
		case r < 32 || r == 0x7f || r == '/' || r == '\\' || r == ':' || r == '"' || r == '*' || r == '?' || r == '<' || r == '>' || r == '|':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	cand := strings.TrimRight(strings.TrimSpace(b.String()), ". ")
	if cand == "" || cand == "." || cand == ".." || IsWindowsReservedDeviceName(cand) {
		return fallbackName
	}
	return cand
}

// ConfineLocalPathWithSymlinkCheck resolves `relPath` strictly inside `rootDir`, blocking `..` segments,
// backslash cross-OS traversal, Windows drive/UNC prefixes, and existing symlink escapes anywhere along the path.
func ConfineLocalPathWithSymlinkCheck(rootDir, relPath string, mustExist bool) (string, error) {
	if strings.TrimSpace(rootDir) == "" || strings.ContainsRune(relPath, 0) {
		return "", ErrPathEscapesRoot
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	if realRoot, eErr := filepath.EvalSymlinks(absRoot); eErr == nil {
		absRoot = realRoot
	}

	slashRel := strings.ReplaceAll(relPath, "\\", "/")
	if len(slashRel) >= 2 && slashRel[1] == ':' {
		return "", ErrPathEscapesRoot
	}
	for _, seg := range strings.Split(slashRel, "/") {
		if seg == ".." {
			return "", ErrPathEscapesRoot
		}
		if seg != "" && seg != "." {
			if strings.ContainsRune(seg, ':') || IsWindowsReservedDeviceName(seg) {
				return "", ErrUnsafeFileName
			}
		}
	}

	cleaned := strings.TrimPrefix(path.Clean("/"+slashRel), "/")
	var candidate string
	if cleaned == "" || cleaned == "." {
		candidate = absRoot
	} else {
		candidate = filepath.Join(absRoot, filepath.FromSlash(cleaned))
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	if !isWithinBaseDir(absRoot, absCand) {
		return "", ErrPathEscapesRoot
	}

	// Walk from absCand up to absRoot to verify that neither the target nor any ancestor is an escaping symlink.
	probe := absCand
	checkedExisting := false
	for {
		fi, lErr := os.Lstat(probe)
		if lErr == nil {
			checkedExisting = true
			if fi.Mode()&os.ModeSymlink != 0 {
				resolved, sErr := filepath.EvalSymlinks(probe)
				if sErr != nil || !isWithinBaseDir(absRoot, resolved) {
					return "", ErrPathEscapesRoot
				}
			} else if resolved, sErr := filepath.EvalSymlinks(probe); sErr == nil {
				if !isWithinBaseDir(absRoot, resolved) {
					return "", ErrPathEscapesRoot
				}
			}
			break
		}
		if mustExist && probe == absCand {
			return "", lErr
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	if mustExist && !checkedExisting {
		return "", os.ErrNotExist
	}
	return absCand, nil
}

func isWithinBaseDir(absBase, absTarget string) bool {
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// StripTerminalControlAndANSI removes ANSI/VT escape sequences (CSI, OSC 52, DCS, APC, SS2/SS3) and
// hazardous C0/C1 control characters from untrusted text (preserving only UTF-8 printable runes, `\n`, `\r`, and `\t`).
func StripTerminalControlAndANSI(s string) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))
	n := len(s)
	i := 0
	for i < n {
		b := s[i]
		if b == 0x1b {
			i++
			if i >= n {
				break
			}
			next := s[i]
			switch next {
			case '[': // CSI: ESC [ ... final byte 0x40..0x7E
				i++
				for i < n {
					c := s[i]
					i++
					if c >= 0x40 && c <= 0x7e {
						break
					}
				}
			case ']', 'P', 'X', '^', '_': // OSC / DCS / SOS / PM / APC terminated by BEL (0x07) or ST (ESC \)
				i++
				for i < n {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < n && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
			default:
				i++
			}
			continue
		}
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			i++
			continue
		}
		i += width
		if r == '\n' || r == '\r' || r == '\t' {
			out.WriteRune(r)
			continue
		}
		if r < 32 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

// SanitizePeerDisplayString strips all ANSI escapes and all control characters (including CR/LF/TAB)
// and truncates to maxRunes so untrusted remote peer banners or LAN discovery packets cannot spoof UI rows.
func SanitizePeerDisplayString(s string, maxRunes int) string {
	clean := StripTerminalControlAndANSI(s)
	clean = strings.Map(func(r rune) rune {
		if r < 32 || r == 0x7f {
			return ' '
		}
		return r
	}, clean)
	clean = strings.TrimSpace(clean)
	if maxRunes > 0 && utf8.RuneCountInString(clean) > maxRunes {
		var b strings.Builder
		cnt := 0
		for _, r := range clean {
			if cnt >= maxRunes {
				break
			}
			b.WriteRune(r)
			cnt++
		}
		return strings.TrimSpace(b.String())
	}
	return clean
}

// BuildSafeTerminalCdCommand constructs an injection-safe directory change command line for an interactive shell,
// rejecting paths containing CR/LF/NUL/ESC control characters.
func BuildSafeTerminalCdCommand(dirPath, targetOS string, isCmdExe bool) (string, error) {
	dirPath = strings.TrimSpace(dirPath)
	if dirPath == "" {
		return "", errors.New("empty directory path")
	}
	for _, r := range dirPath {
		if r < 32 || r == 0x7f {
			return "", errors.New("directory path contains control characters")
		}
	}
	isWin := strings.EqualFold(targetOS, "windows") ||
		(len(dirPath) >= 2 && dirPath[1] == ':') ||
		(len(dirPath) >= 3 && dirPath[0] == '/' && dirPath[2] == ':')
	if isWin {
		winDir := dirPath
		if len(winDir) >= 3 && winDir[0] == '/' && winDir[2] == ':' {
			winDir = winDir[1:]
		}
		winDir = strings.ReplaceAll(winDir, "/", "\\")
		if strings.ContainsRune(winDir, '"') {
			return "", errors.New("windows directory path contains illegal quote character")
		}
		if isCmdExe {
			if strings.ContainsAny(winDir, "%!") {
				return "", errors.New("cmd.exe directory path contains environment expansion metacharacters")
			}
			return fmt.Sprintf("cd /d \"%s\"\r\n", winDir), nil
		}
		// PowerShell single-quoted literal string: zero variable, subexpression, or backtick evaluation.
		escaped := strings.ReplaceAll(winDir, "'", "''")
		return fmt.Sprintf("Set-Location -LiteralPath '%s'\r\n", escaped), nil
	}
	escaped := strings.ReplaceAll(dirPath, "'", `'\''`)
	if strings.HasPrefix(dirPath, "-") {
		return fmt.Sprintf("cd -- '%s'\n", escaped), nil
	}
	return fmt.Sprintf("cd '%s'\n", escaped), nil
}
