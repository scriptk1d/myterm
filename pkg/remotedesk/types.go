/**
 * @file types.go
 * @brief Unified Graphical Remote Desktop session interface (VNC RFB 3.8 & RDP MS-RDPBCGR) and keycode mappers.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"crypto/des"
	"image"

	"myterm/pkg/protocol"
)

// Pointer button bitmask constants (RFC 6143 RFB & unified RemoteDesk pointer mask).
const (
	ButtonLeft      uint8 = 1 << 0
	ButtonMiddle    uint8 = 1 << 1
	ButtonRight     uint8 = 1 << 2
	ButtonWheelUp   uint8 = 1 << 3
	ButtonWheelDown uint8 = 1 << 4
)

// Common X11 Keysyms used by VNC RFB KeyEvent and mapped to RDP XT Scancodes.
const (
	KeysymBackSpace uint32 = 0xff08
	KeysymTab       uint32 = 0xff09
	KeysymReturn    uint32 = 0xff0d
	KeysymEscape    uint32 = 0xff1b
	KeysymInsert    uint32 = 0xff63
	KeysymDelete    uint32 = 0xffff
	KeysymHome      uint32 = 0xff50
	KeysymLeft      uint32 = 0xff51
	KeysymUp        uint32 = 0xff52
	KeysymRight     uint32 = 0xff53
	KeysymDown      uint32 = 0xff54
	KeysymPageUp    uint32 = 0xff55
	KeysymPageDown  uint32 = 0xff56
	KeysymEnd       uint32 = 0xff57
	KeysymF1        uint32 = 0xffbe
	KeysymF2        uint32 = 0xffbf
	KeysymF3        uint32 = 0xffc0
	KeysymF4        uint32 = 0xffc1
	KeysymF5        uint32 = 0xffc2
	KeysymF6        uint32 = 0xffc3
	KeysymF7        uint32 = 0xffc4
	KeysymF8        uint32 = 0xffc5
	KeysymF9        uint32 = 0xffc6
	KeysymF10       uint32 = 0xffc7
	KeysymF11       uint32 = 0xffc8
	KeysymF12       uint32 = 0xffc9
	KeysymShiftL    uint32 = 0xffe1
	KeysymControlL  uint32 = 0xffe3
	KeysymAltL      uint32 = 0xffe9
	KeysymSuperL    uint32 = 0xffeb
)

// DesktopSession extends protocol.Session with live GPU-ready RGBA framebuffer access,
// protocol diagnostic logs, and interactive mouse/keyboard/clipboard forwarding for graphical VNC and RDP tabs.
type DesktopSession interface {
	protocol.Session
	DesktopProtocol() string // "VNC (RFB 3.8)", "RDP (NLA/CredSSP)", "RDP (TLS)", etc.
	DesktopTitle() string
	Resolution() (width, height int)
	FrameSeq() uint64
	SnapshotRGBA() *image.RGBA
	ProtocolLogs() []string
	SendPointer(x, y int, buttonMask uint8) error
	SendKey(keysym uint32, scancode uint16, down bool) error
	SendClipboard(text string) error
	SendSpecialCombo(combo string) error
}

// VNCReverseKeyBits reverses bit order within each byte of an 8-byte VNC password
// as mandated by the historical RFB VNC DES Challenge-Response specification.
func VNCReverseKeyBits(password string) [8]byte {
	var key [8]byte
	raw := []byte(password)
	for i := 0; i < 8 && i < len(raw); i++ {
		b := raw[i]
		var rev byte
		for bit := 0; bit < 8; bit++ {
			if b&(1<<bit) != 0 {
				rev |= 1 << (7 - bit)
			}
		}
		key[i] = rev
	}
	return key
}

// VNCEncryptChallenge encrypts a 16-byte RFB server challenge using VNC's bit-reversed single-DES ECB mode.
func VNCEncryptChallenge(challenge [16]byte, password string) ([16]byte, error) {
	var out [16]byte
	key := VNCReverseKeyBits(password)
	blk, err := des.NewCipher(key[:])
	if err != nil {
		return out, err
	}
	blk.Encrypt(out[0:8], challenge[0:8])
	blk.Encrypt(out[8:16], challenge[8:16])
	return out, nil
}

// KeysymToXTScancode maps an X11 keysym / ASCII rune to an IBM PC Set-1 XT scancode + extended flag (for RDP).
func KeysymToXTScancode(keysym uint32) (scancode uint8, extended bool) {
	switch keysym {
	case KeysymEscape:
		return 0x01, false
	case KeysymBackSpace:
		return 0x0E, false
	case KeysymTab:
		return 0x0F, false
	case KeysymReturn:
		return 0x1C, false
	case KeysymControlL:
		return 0x1D, false
	case KeysymShiftL:
		return 0x2A, false
	case KeysymAltL:
		return 0x38, false
	case KeysymSuperL:
		return 0x5B, true
	case KeysymDelete:
		return 0x53, true
	case KeysymInsert:
		return 0x52, true
	case KeysymHome:
		return 0x47, true
	case KeysymEnd:
		return 0x4F, true
	case KeysymPageUp:
		return 0x49, true
	case KeysymPageDown:
		return 0x51, true
	case KeysymUp:
		return 0x48, true
	case KeysymLeft:
		return 0x4B, true
	case KeysymRight:
		return 0x4D, true
	case KeysymDown:
		return 0x50, true
	case ' ':
		return 0x39, false
	}
	if keysym >= KeysymF1 && keysym <= KeysymF10 {
		return uint8(0x3B + (keysym - KeysymF1)), false
	}
	if keysym == KeysymF11 {
		return 0x57, false
	}
	if keysym == KeysymF12 {
		return 0x58, false
	}
	c := keysym
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	switch c {
	case '1', '!':
		return 0x02, false
	case '2', '@':
		return 0x03, false
	case '3', '#':
		return 0x04, false
	case '4', '$':
		return 0x05, false
	case '5', '%':
		return 0x06, false
	case '6', '^':
		return 0x07, false
	case '7', '&':
		return 0x08, false
	case '8', '*':
		return 0x09, false
	case '9', '(':
		return 0x0A, false
	case '0', ')':
		return 0x0B, false
	case '-', '_':
		return 0x0C, false
	case '=', '+':
		return 0x0D, false
	case 'q':
		return 0x10, false
	case 'w':
		return 0x11, false
	case 'e':
		return 0x12, false
	case 'r':
		return 0x13, false
	case 't':
		return 0x14, false
	case 'y':
		return 0x15, false
	case 'u':
		return 0x16, false
	case 'i':
		return 0x17, false
	case 'o':
		return 0x18, false
	case 'p':
		return 0x19, false
	case '[', '{':
		return 0x1A, false
	case ']', '}':
		return 0x1B, false
	case 'a':
		return 0x1E, false
	case 's':
		return 0x1F, false
	case 'd':
		return 0x20, false
	case 'f':
		return 0x21, false
	case 'g':
		return 0x22, false
	case 'h':
		return 0x23, false
	case 'j':
		return 0x24, false
	case 'k':
		return 0x25, false
	case 'l':
		return 0x26, false
	case ';', ':':
		return 0x27, false
	case '\'', '"':
		return 0x28, false
	case '`', '~':
		return 0x29, false
	case '\\', '|':
		return 0x2B, false
	case 'z':
		return 0x2C, false
	case 'x':
		return 0x2D, false
	case 'c':
		return 0x2E, false
	case 'v':
		return 0x2F, false
	case 'b':
		return 0x30, false
	case 'n':
		return 0x31, false
	case 'm':
		return 0x32, false
	case ',', '<':
		return 0x33, false
	case '.', '>':
		return 0x34, false
	case '/', '?':
		return 0x35, false
	}
	return 0, false
}
