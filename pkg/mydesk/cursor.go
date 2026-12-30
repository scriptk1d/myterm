// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file cursor.go
 * @brief Out-of-band hardware pointer protocol (`MsgCursorPos = 0x0D` and `MsgCursorShape = 0x0E`)
 *        decoupling 60-120 Hz mouse motion and cursor shape bitmaps from desktop video tiles (`0` dirty video tiles
 *        on mouse movement over idle desktops, cached by 64-bit FNV-1a shape signature).
 * @ingroup mydesk
 */
package mydesk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"sync"

	"myterm/pkg/webshare"
)

// HardwareCursor represents an OS-captured hardware pointer frame prior to wire serialization.
type HardwareCursor struct {
	Visible bool
	X       int
	Y       int
	HotX    int
	HotY    int
	ShapeID uint64
	RGBA    *image.RGBA
}

// RemoteCursorSnapshot exposes the latest out-of-band cursor position and cached RGBA sprite on a ClientSession.
type RemoteCursorSnapshot struct {
	Visible bool
	X       int
	Y       int
	HotX    int
	HotY    int
	Width   int
	Height  int
	ShapeID uint64
	RGBA    *image.RGBA
	Seq     uint64
}

type cachedRemoteCursorShape struct {
	shapeID uint64
	width   int
	height  int
	hotX    int
	hotY    int
	rgba    *image.RGBA
}

var sharedDefaultCursorRGBA = sync.OnceValue(func() *image.RGBA {
	img, _ := webshare.DefaultArrowCursorRGBA()
	return img
})

// DefaultCursorPlaceholderRGBA returns a shared 24x24 default arrow RGBA sprite for initial GPU bitmap allocation.
func DefaultCursorPlaceholderRGBA() *image.RGBA {
	return sharedDefaultCursorRGBA()
}

// EncodeCursorPosPayload packs an out-of-band cursor state into a fixed 13-byte `MsgCursorPos` record:
// `[flags(1B: bit0=visible) | x(2B int16) | y(2B int16) | shapeID(8B uint64)]`.
func EncodeCursorPosPayload(visible bool, x, y int, shapeID uint64) [13]byte {
	var out [13]byte
	if visible {
		out[0] = 0x01
	}
	cx := max(-32768, min(32767, x))
	cy := max(-32768, min(32767, y))
	binary.BigEndian.PutUint16(out[1:3], uint16(int16(cx)))
	binary.BigEndian.PutUint16(out[3:5], uint16(int16(cy)))
	binary.BigEndian.PutUint64(out[5:13], shapeID)
	return out
}

// DecodeCursorPosPayload parses a 13-byte `MsgCursorPos` record.
func DecodeCursorPosPayload(payload []byte) (visible bool, x, y int, shapeID uint64, err error) {
	if len(payload) < 13 {
		return false, 0, 0, 0, errors.New("mydesk: truncated MsgCursorPos")
	}
	visible = (payload[0] & 0x01) != 0
	x = int(int16(binary.BigEndian.Uint16(payload[1:3])))
	y = int(int16(binary.BigEndian.Uint16(payload[3:5])))
	shapeID = binary.BigEndian.Uint64(payload[5:13])
	return visible, x, y, shapeID, nil
}

// EncodeCursorShapePayload compresses an RGBA cursor sprite with Zstandard into a `MsgCursorShape` record:
// `[shapeID(8B) | width(2B) | height(2B) | hotX(2B) | hotY(2B) | zstdRGBA...]`.
func EncodeCursorShapePayload(shapeID uint64, hotX, hotY int, rgba *image.RGBA) ([]byte, error) {
	if rgba == nil || shapeID == 0 {
		return nil, errors.New("mydesk: empty cursor shape")
	}
	b := rgba.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 || w > 256 || h > 256 {
		return nil, fmt.Errorf("mydesk: invalid cursor dimensions %dx%d", w, h)
	}
	raw := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		sOff := (b.Min.Y+y-rgba.Rect.Min.Y)*rgba.Stride + (b.Min.X-rgba.Rect.Min.X)*4
		copy(raw[y*w*4:(y+1)*w*4], rgba.Pix[sOff:sOff+w*4])
	}
	enc := sharedZstdEncoder()
	if enc == nil {
		return nil, errors.New("mydesk: zstd encoder unavailable")
	}
	comp := enc.EncodeAll(raw, make([]byte, 0, len(raw)/2))
	out := make([]byte, 16+len(comp))
	binary.BigEndian.PutUint64(out[0:8], shapeID)
	binary.BigEndian.PutUint16(out[8:10], uint16(w))
	binary.BigEndian.PutUint16(out[10:12], uint16(h))
	binary.BigEndian.PutUint16(out[12:14], uint16(max(0, min(w-1, hotX))))
	binary.BigEndian.PutUint16(out[14:16], uint16(max(0, min(h-1, hotY))))
	copy(out[16:], comp)
	return out, nil
}

// DecodeCursorShapePayload decompresses and validates a `MsgCursorShape` record.
func DecodeCursorShapePayload(payload []byte) (*cachedRemoteCursorShape, error) {
	if len(payload) < 17 {
		return nil, errors.New("mydesk: truncated MsgCursorShape")
	}
	shapeID := binary.BigEndian.Uint64(payload[0:8])
	w := int(binary.BigEndian.Uint16(payload[8:10]))
	h := int(binary.BigEndian.Uint16(payload[10:12]))
	hotX := int(binary.BigEndian.Uint16(payload[12:14]))
	hotY := int(binary.BigEndian.Uint16(payload[14:16]))
	if shapeID == 0 || w <= 0 || h <= 0 || w > 256 || h > 256 {
		return nil, fmt.Errorf("mydesk: invalid cursor shape header %dx%d", w, h)
	}
	dec := sharedZstdDecoder()
	if dec == nil {
		return nil, errors.New("mydesk: zstd decoder unavailable")
	}
	raw, err := dec.DecodeAll(payload[16:], make([]byte, 0, w*h*4))
	if err != nil || len(raw) != w*h*4 {
		return nil, fmt.Errorf("mydesk: cursor zstd decode failed (len=%d err=%v)", len(raw), err)
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	copy(img.Pix, raw)
	return &cachedRemoteCursorShape{
		shapeID: shapeID,
		width:   w,
		height:  h,
		hotX:    min(hotX, w-1),
		hotY:    min(hotY, h-1),
		rgba:    img,
	}, nil
}
