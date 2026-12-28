// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"math"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	terminal "myterm/pkg/vtterm"
)

// PrimaryButton renders a consistent 28px accent action button.
func PrimaryButton[T ui.StringValue](label T, onClick func()) ui.Element {
	btn := ui.Button(label).Style(
		s.Height(28),
		s.Padding(0, 12),
		s.Radius(4),
		s.FontSize(11.5),
		s.FontWeight(s.Semibold),
		s.Background(s.Palette.Accent),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Accent),
		s.TextColor(s.Hex("#FFFFFF")),
		s.Hover(s.Opacity(0.90)),
		s.Cursor(s.CursorPointer),
		s.SingleLine(true),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// SecondaryButton renders a consistent 28px neutral outlined control button.
func SecondaryButton[T ui.StringValue](label T, onClick func()) ui.Element {
	btn := ui.Button(label).Style(
		s.Height(28),
		s.Padding(0, 11),
		s.Radius(4),
		s.FontSize(11.5),
		s.FontWeight(s.Medium),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
		s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
		s.Cursor(s.CursorPointer),
		s.SingleLine(true),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// CompactButton renders a 24px toolbar or header action button.
func CompactButton[T ui.StringValue](label T, active bool, onClick func()) ui.Element {
	bg := s.Palette.Surface
	border := s.Palette.Border
	fg := s.Palette.Text
	if active {
		bg = s.Palette.SurfaceHover
		border = s.Palette.Accent
		fg = s.Palette.Accent
	}
	btn := ui.Button(label).Style(
		s.Height(24),
		s.Padding(0, 9),
		s.Radius(4),
		s.FontSize(11),
		s.FontWeight(s.Medium),
		s.Background(bg),
		s.BorderWidth(1),
		s.BorderColor(border),
		s.TextColor(fg),
		s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
		s.Cursor(s.CursorPointer),
		s.SingleLine(true),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// DangerButton renders a 28px high-contrast destructive confirmation button.
func DangerButton[T ui.StringValue](label T, onClick func()) ui.Element {
	btn := ui.Button(label).Style(
		s.Height(28),
		s.Padding(0, 12),
		s.Radius(4),
		s.FontSize(11.5),
		s.FontWeight(s.Semibold),
		s.Background(s.Hex("#DC2626")),
		s.BorderWidth(1),
		s.BorderColor(s.Hex("#DC2626")),
		s.TextColor(s.Hex("#FFFFFF")),
		s.Hover(s.Opacity(0.88)),
		s.Cursor(s.CursorPointer),
		s.SingleLine(true),
		s.Shrink(0),
	)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// BadgePill renders a compact monospace tag pill with subtle tinted border.
func BadgePill(text string, hexColor string) ui.Element {
	col := s.Palette.Accent
	if hexColor != "" {
		col = s.Hex(hexColor)
	}
	return ui.Row().Style(
		s.Height(18),
		s.Padding(0, 6),
		s.Radius(3),
		s.Align(s.Center),
		s.Background(col.Alpha(0.16)),
		s.BorderWidth(1),
		s.BorderColor(col.Alpha(0.45)),
		s.Shrink(0),
	).Children(func() {
		ui.Text(text).Style(
			s.Font("monospace"),
			s.FontSize(9.5),
			s.FontWeight(s.Semibold),
			s.TextColor(col),
			s.SingleLine(true),
		)
	})
}

// SectionHeader renders a clean left-aligned panel/studio title row with an
// optional right-side action slot.
func SectionHeader[T ui.StringValue](title T, rightActions func()) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Height(34),
		s.Padding(0, 10),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
		s.Shrink(0),
	).Children(func() {
		ui.Text(title).Style(
			s.FontSize(12),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Palette.Text),
			s.SingleLine(true),
		)
		if rightActions != nil {
			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(0)).Children(rightActions)
		}
	})
}

// StyledInput applies consistent 28px single-line input styling to a TextInput.
func StyledInput(sig *ui.Signal[string], placeholder string, width float32) ui.Element {
	in := ui.TextInput(sig).Placeholder(placeholder).Style(
		s.Height(28),
		s.Padding(0, 8),
		s.Radius(4),
		s.FontSize(11.5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
	)
	if width > 0 {
		in.Style(s.Width(width))
	} else {
		in.Style(s.Width(0), s.Grow(1))
	}
	return in
}

// NewSmoothCursorPainter returns a reusable KDE Konsole-style smooth animated
// CursorPainter for pkg/vtterm terminals, supporting dual-edge horizontal
// elastic glide, crisp 2px bar/underline thickness, inverse glyph clipping,
// and zero-idle-loop breathing blink.
func NewSmoothCursorPainter(enabled func() bool) terminal.CursorPainter {
	type animState struct {
		init      bool
		wasHidden bool
		gx, gy    float32
		cw, ch    float32
		style     terminal.CursorStyle
		l, t      float32
		r, b      float32
		tl, tt    float32
		tr, tb    float32
		gliding   bool
		lastAt    time.Time
		valid     bool
		rect      ui.Rect
		alpha     float32
		nextFrame bool
		after     time.Duration
	}
	st := &animState{wasHidden: true}

	const (
		halfPeriod = 600 * time.Millisecond
		fullCycle  = 1200 * time.Millisecond
		plateau    = 440 * time.Millisecond
		fadeDur    = 160 * time.Millisecond
	)

	scaleAlpha := func(col s.Color, a float32) s.Color {
		if a >= 0.999 {
			return col
		}
		if a <= 0.001 {
			return col.Alpha(0)
		}
		base := float32(col.A) / 255.0
		if col.A == 0 {
			base = 1.0
		}
		return col.Alpha(base * a)
	}

	abs32 := func(v float32) float32 {
		if v < 0 {
			return -v
		}
		return v
	}

	return func(p *ui.Painter, c terminal.CursorPaint) {
		if c.Layer == terminal.CursorUnder {
			st.valid = false
			st.nextFrame = false
			st.after = 0

			cw, ch := c.CellSize.Width, c.CellSize.Height
			target := c.TargetRect
			if target.W <= 0 || target.H <= 0 {
				target = c.Rect
			}
			if !(c.Visible || c.Shown) || cw <= 0 || ch <= 0 || target.W <= 0 || target.H <= 0 {
				st.wasHidden = true
				st.gliding = false
				return
			}
			if enabled != nil && !enabled() {
				st.init = true
				st.wasHidden = false
				st.gliding = false
				st.l, st.t, st.r, st.b = target.X, target.Y, target.X+target.W, target.Y+target.H
				if !c.Shown {
					return
				}
				st.valid = true
				st.rect = target
				st.alpha = 1.0
				if c.Style == terminal.CursorBlock && c.Focused {
					p.Fill(st.rect, c.Color, 0)
				}
				return
			}

			now := p.Now()
			if now.IsZero() {
				now = time.Now()
			}
			tL, tT, tR, tB := target.X, target.Y, target.X+target.W, target.Y+target.H
			geomReset := !st.init || st.wasHidden || st.style != c.Style ||
				abs32(st.gx-c.Grid.X) > 0.5 || abs32(st.gy-c.Grid.Y) > 0.5 ||
				abs32(st.cw-cw) > 0.25 || abs32(st.ch-ch) > 0.25

			if geomReset {
				st.init = true
				st.wasHidden = false
				st.gx, st.gy, st.cw, st.ch = c.Grid.X, c.Grid.Y, cw, ch
				st.style = c.Style
				st.l, st.t, st.r, st.b = tL, tT, tR, tB
				st.tl, st.tt, st.tr, st.tb = tL, tT, tR, tB
				st.gliding = false
				st.lastAt = now
			} else {
				moved := abs32(tL-st.tl) > 0.25 || abs32(tT-st.tt) > 0.25 ||
					abs32(tR-st.tr) > 0.25 || abs32(tB-st.tb) > 0.25
				if moved {
					jumpCols := abs32(tL-st.l) / cw
					jumpRows := abs32(tT-st.t) / ch
					if jumpCols > 96 || jumpRows > 32 {
						st.l, st.t, st.r, st.b = tL, tT, tR, tB
						st.gliding = false
					} else {
						if !st.gliding {
							st.lastAt = now
						}
						st.gliding = true
					}
					st.tl, st.tt, st.tr, st.tb = tL, tT, tR, tB
				}
			}

			if st.gliding {
				dt := float32(now.Sub(st.lastAt).Seconds())
				st.lastAt = now
				if dt < 0 {
					dt = 0
				} else if dt > 0.050 {
					dt = 0.050
				}
				if dt > 0 {
					aLead := float32(1.0 - math.Exp(float64(-56.0*dt)))
					aTrail := float32(1.0 - math.Exp(float64(-34.0*dt)))
					aY := float32(1.0 - math.Exp(float64(-48.0*dt)))
					if c.Style == terminal.CursorBlock && abs32(st.tt-st.t) < 0.35*ch {
						if st.tl >= st.l {
							st.r += (st.tr - st.r) * aLead
							st.l += (st.tl - st.l) * aTrail
						} else {
							st.l += (st.tl - st.l) * aLead
							st.r += (st.tr - st.r) * aTrail
						}
						maxSpan := (tR - tL) * 1.85
						if st.r-st.l > maxSpan {
							if st.tl >= st.l {
								st.l = st.r - maxSpan
							} else {
								st.r = st.l + maxSpan
							}
						}
					} else {
						w := tR - tL
						st.l += (st.tl - st.l) * aY
						st.r = st.l + w
					}
					h := tB - tT
					st.t += (st.tt - st.t) * aY
					st.b = st.t + h
				}
				if abs32(st.tl-st.l) <= 0.35 && abs32(st.tr-st.r) <= 0.35 &&
					abs32(st.tt-st.t) <= 0.35 && abs32(st.tb-st.b) <= 0.35 {
					st.l, st.t, st.r, st.b = st.tl, st.tt, st.tr, st.tb
					st.gliding = false
				} else {
					st.nextFrame = true
				}
			}

			alpha := float32(1.0)
			if c.Blinking && c.Focused && !st.gliding {
				el := c.BlinkElapsed
				if el < 0 {
					el = 0
				}
				phase := el % fullCycle
				switch {
				case phase < plateau:
					alpha = 1.0
					if !st.nextFrame {
						st.after = plateau - phase
					}
				case phase < halfPeriod:
					u := float32(phase-plateau) / float32(fadeDur)
					alpha = 1.0 - u*u*(3.0-2.0*u)
					st.nextFrame = true
				case phase < halfPeriod+plateau:
					alpha = 0.0
					if !st.nextFrame {
						st.after = (halfPeriod + plateau) - phase
					}
				default:
					u := float32(phase-(halfPeriod+plateau)) / float32(fadeDur)
					alpha = u * u * (3.0 - 2.0*u)
					st.nextFrame = true
				}
			}

			st.valid = true
			st.rect = ui.Rect{X: st.l, Y: st.t, W: max(1, st.r-st.l), H: max(1, st.b-st.t)}
			st.alpha = alpha

			if st.nextFrame {
				p.RepaintNext()
			} else if st.after > 0 {
				p.RepaintAfter(st.after)
			}
			if alpha > 0.002 && c.Style == terminal.CursorBlock && c.Focused {
				p.Fill(st.rect, scaleAlpha(c.Color, alpha), 0)
			}
			return
		}

		if !st.valid {
			return
		}
		if st.nextFrame {
			p.RepaintNext()
		} else if st.after > 0 {
			p.RepaintAfter(st.after)
		}
		if st.alpha <= 0.002 {
			return
		}
		col := scaleAlpha(c.Color, st.alpha)
		if !c.Focused {
			if c.Style == terminal.CursorBlock {
				p.Border(st.rect, col, 1, 0)
			} else {
				p.Fill(st.rect, col, 0)
			}
			return
		}
		if c.Style == terminal.CursorBlock {
			c.DrawText(p, st.rect, scaleAlpha(c.TextColor, st.alpha))
		} else {
			p.Fill(st.rect, col, 0)
		}
	}
}

// FullWidthInput renders a consistent 28px single-line input stretching across
// the full width of a vertical column container.
func FullWidthInput(sig *ui.Signal[string], placeholder string) ui.Element {
	return ui.TextInput(sig).Placeholder(placeholder).Style(
		s.Width(s.Fill),
		s.Height(28),
		s.Padding(0, 8),
		s.Radius(4),
		s.FontSize(11.5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.TextColor(s.Palette.Text),
	)
}
