// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file cursor_anim.go
 * @brief KDE Konsole-style smooth animated terminal cursor painter supporting frame-rate-independent
 *        dual-edge elastic glide interpolation, inverse glyph clipping over characters in flight,
 *        zero-idle-loop smooth breathing blink, and instant live toggle via Settings -> Terminal.
 * @ingroup workbench
 */
package workbench

import (
	"math"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	terminal "myterm/pkg/vtterm"
)

func init() {
	uiCatalogs["zh-CN"]["settings.cursor_smooth_anim"] = "启用光标平滑移动与呼吸渐变动画 (Konsole 风格)"
	uiCatalogs["zh-TW"]["settings.cursor_smooth_anim"] = "啟用游標平滑移動與呼吸漸變動畫 (Konsole 風格)"
	uiCatalogs["en"]["settings.cursor_smooth_anim"] = "Enable Smooth Cursor Glide & Fade Animation (Konsole Style)"
	uiCatalogs["ja"]["settings.cursor_smooth_anim"] = "カーソルの滑らか移動・フェードアニメーションを有効化 (Konsole 風)"
}

// AnimatedCursorTelemetry captures the most recent painted sub-pixel animated cursor frame on a TabSession.
type AnimatedCursorTelemetry struct {
	Rect    ui.Rect
	Target  ui.Rect
	Alpha   float32
	Gliding bool
	Phase   time.Duration
	Valid   bool
}

type konsoleCursorAnimState struct {
	initialized bool
	wasHidden   bool

	gridX, gridY float32
	cellW, cellH float32
	lastStyle    terminal.CursorStyle

	left, top, right, bottom             float32
	targetL, targetT, targetR, targetB   float32
	gliding                              bool
	lastStepAt                           time.Time
	lastMoveAt                           time.Time

	// Cached per-frame outputs computed during CursorUnder and shared with CursorOver
	// so both layers paint at the exact same sub-pixel coordinates and schedule identical wakeups.
	frameValid        bool
	frameRect         ui.Rect
	frameAlpha        float32
	frameRepaintNext  bool
	frameRepaintAfter time.Duration
}

const (
	konsoleBlinkHalfPeriod = 600 * time.Millisecond
	konsoleBlinkFullCycle  = 2 * konsoleBlinkHalfPeriod
	konsoleBlinkPlateau    = 440 * time.Millisecond
	konsoleBlinkFadeDur    = konsoleBlinkHalfPeriod - konsoleBlinkPlateau // 160ms smooth fade window
)

func scaleCursorColorAlpha(col s.Color, alpha float32) s.Color {
	if alpha >= 0.999 {
		return col
	}
	if alpha <= 0.001 {
		return col.Alpha(0)
	}
	baseA := float32(col.A) / 255.0
	if col.A == 0 {
		baseA = 1.0
	}
	return col.Alpha(baseA * alpha)
}

func abs32(v float32) float32 {
	if v < 0 {
		return -v
	}
	return v
}

// MakeTerminalCursorPainterWithApp returns a Konsole-style smooth animated CursorPainter bound to app's live settings and tab.
func MakeTerminalCursorPainterWithApp(app *AppState, tab *TabSession) terminal.CursorPainter {
	st := &konsoleCursorAnimState{wasHidden: true}

	return func(p *ui.Painter, c terminal.CursorPaint) {
		if c.Layer == terminal.CursorUnder {
			cw := c.CellSize.Width
			ch := c.CellSize.Height

			// Always feed the logical target cell (never mid-glide coordinates) to the IDE LSP popup anchor.
			if tab != nil && cw > 0 && ch > 0 {
				localX := float32(12) + (c.Cell.X - c.Grid.X)
				localY := float32(8) + (c.Cell.Y - c.Grid.Y)
				paneW := c.Grid.W + 24
				paneH := c.Grid.H + 16
				tab.recordPaintedCursor(localX, localY, cw, ch, paneW, paneH)
			}

			st.frameValid = false
			st.frameRepaintNext = false
			st.frameRepaintAfter = 0

			target := c.TargetRect
			if target.W <= 0 || target.H <= 0 {
				target = c.Rect
			}
			isLogicallyVisible := c.Visible || c.Shown
			if !isLogicallyVisible || cw <= 0 || ch <= 0 || target.W <= 0 || target.H <= 0 {
				st.wasHidden = true
				st.gliding = false
				if tab != nil {
					tab.recordAnimatedCursor(AnimatedCursorTelemetry{})
				}
				return
			}

			smooth := true
			if app != nil && app.Settings != nil && app.Settings.CursorSmoothAnim != nil {
				smooth = app.Settings.CursorSmoothAnim.Peek()
			}

			if !smooth {
				st.initialized = true
				st.wasHidden = false
				st.gliding = false
				st.gridX, st.gridY = c.Grid.X, c.Grid.Y
				st.cellW, st.cellH = cw, ch
				st.lastStyle = c.Style
				st.left, st.top = target.X, target.Y
				st.right, st.bottom = target.X+target.W, target.Y+target.H
				st.targetL, st.targetT, st.targetR, st.targetB = st.left, st.top, st.right, st.bottom
				if !c.Shown {
					if tab != nil {
						tab.recordAnimatedCursor(AnimatedCursorTelemetry{
							Rect: target, Target: target, Alpha: 0, Gliding: false, Valid: true,
						})
					}
					return
				}
				st.frameValid = true
				st.frameRect = c.Rect
				if st.frameRect.W <= 0 {
					st.frameRect = target
				}
				st.frameAlpha = 1.0
				if tab != nil {
					tab.recordAnimatedCursor(AnimatedCursorTelemetry{
						Rect: st.frameRect, Target: target, Alpha: 1.0, Gliding: false, Valid: true,
					})
				}
				if c.Style == terminal.CursorBlock && c.Focused {
					p.Fill(st.frameRect, c.Color, 0)
				}
				return
			}

			now := p.Now()
			if now.IsZero() {
				now = time.Now()
			}

			tL := target.X
			tT := target.Y
			tR := target.X + target.W
			tB := target.Y + target.H

			gridShifted := abs32(c.Grid.X-st.gridX) > 0.5 || abs32(c.Grid.Y-st.gridY) > 0.5
			cellChanged := abs32(cw-st.cellW) > 0.05 || abs32(ch-st.cellH) > 0.05

			if !st.initialized || st.wasHidden || gridShifted || cellChanged {
				st.initialized = true
				st.wasHidden = false
				st.gliding = false
				st.gridX, st.gridY = c.Grid.X, c.Grid.Y
				st.cellW, st.cellH = cw, ch
				st.lastStyle = c.Style
				st.left, st.top, st.right, st.bottom = tL, tT, tR, tB
				st.targetL, st.targetT, st.targetR, st.targetB = tL, tT, tR, tB
				st.lastStepAt = now
			} else {
				st.lastStyle = c.Style
				targetChanged := abs32(tL-st.targetL) > 0.1 ||
					abs32(tT-st.targetT) > 0.1 ||
					abs32(tR-st.targetR) > 0.1 ||
					abs32(tB-st.targetB) > 0.1

				if targetChanged {
					st.targetL, st.targetT, st.targetR, st.targetB = tL, tT, tR, tB
					st.lastMoveAt = now

					// Clamp extreme full-screen jumps (such as `clear` jumping 40 rows) so the cursor
					// performs a crisp local Konsole arrival glide rather than streaking across 40 rows.
					curCX := (st.left + st.right) * 0.5
					curCY := (st.top + st.bottom) * 0.5
					tgtCX := (tL + tR) * 0.5
					tgtCY := (tT + tB) * 0.5
					dx := tgtCX - curCX
					dy := tgtCY - curCY
					maxDX := 14.0 * cw
					maxDY := 6.0 * ch
					if abs32(dx) > maxDX {
						curW := max(2, st.right-st.left)
						clampedCX := tgtCX - float32(math.Copysign(float64(maxDX), float64(dx)))
						st.left = clampedCX - curW*0.5
						st.right = clampedCX + curW*0.5
					}
					if abs32(dy) > maxDY {
						curH := max(2, st.bottom-st.top)
						clampedCY := tgtCY - float32(math.Copysign(float64(maxDY), float64(dy)))
						st.top = clampedCY - curH*0.5
						st.bottom = clampedCY + curH*0.5
					}

					if !st.gliding {
						st.gliding = true
						// Seed an 8ms initial step so Frame 1 visibly begins gliding without using a stale idle delta.
						st.lastStepAt = now.Add(-8 * time.Millisecond)
					}
				}

				if st.gliding {
					dt := now.Sub(st.lastStepAt).Seconds()
					if dt < 0.001 {
						dt = 0.008
					} else if dt > 0.045 {
						dt = 0.045
					}
					st.lastStepAt = now

					// Konsole smooth caret dynamics:
					// - Block cursors moving along a row exhibit subtle dual-edge elastic stretch (capped at 1.85x width).
					// - Thin Bar (I-Beam) and Underline cursors preserve their crisp 2px thickness throughout 1D/2D glides.
					sameRowBlock := c.Style == terminal.CursorBlock && abs32(tT-st.top) <= ch*0.35
					tauL, tauR := 0.022, 0.022
					if sameRowBlock {
						if tR > st.right+0.1 || tL > st.left+0.1 {
							tauR = 0.017 // moving right: right edge leads
							tauL = 0.028 // left edge trails smoothly
						} else if tL < st.left-0.1 || tR < st.right-0.1 {
							tauL = 0.017 // moving left: left edge leads
							tauR = 0.028 // right edge trails smoothly
						}
					}

					tauT, tauB := 0.022, 0.022
					st.left += (tL - st.left) * float32(1.0-math.Exp(-dt/tauL))
					st.right += (tR - st.right) * float32(1.0-math.Exp(-dt/tauR))
					st.top += (tT - st.top) * float32(1.0-math.Exp(-dt/tauT))
					st.bottom += (tB - st.bottom) * float32(1.0-math.Exp(-dt/tauB))

					if !sameRowBlock {
						// Preserve exact beam/underline thickness during 2D glides
						cx := (st.left + st.right) * 0.5
						cy := (st.top + st.bottom) * 0.5
						st.left = cx - target.W*0.5
						st.right = cx + target.W*0.5
						st.top = cy - target.H*0.5
						st.bottom = cy + target.H*0.5
					} else if maxW := target.W * 1.85; st.right-st.left > maxW {
						if tL < st.left {
							st.right = st.left + maxW
						} else {
							st.left = st.right - maxW
						}
					}

					minW := min(float32(2.0), target.W)
					if st.right < st.left+minW {
						st.right = st.left + minW
					}
					minH := min(float32(2.0), target.H)
					if st.bottom < st.top+minH {
						st.bottom = st.top + minH
					}

					errMax := max(
						max(abs32(tL-st.left), abs32(tR-st.right)),
						max(abs32(tT-st.top), abs32(tB-st.bottom)),
					)
					if errMax <= 0.20 {
						st.left, st.top, st.right, st.bottom = tL, tT, tR, tB
						st.gliding = false
					} else {
						st.frameRepaintNext = true
					}
				}
			}

			// Konsole smooth breathing blink (zero continuous polling on solid plateaus; smoothstep fade transitions).
			alpha := float32(1.0)
			var elapsed time.Duration
			if st.gliding {
				alpha = 1.0
			} else if c.Blinking && c.Focused {
				elapsed = c.BlinkElapsed
				if !st.lastMoveAt.IsZero() {
					if sinceMove := now.Sub(st.lastMoveAt); sinceMove >= 0 && sinceMove < elapsed {
						elapsed = sinceMove
					}
				}
				if elapsed < 0 {
					elapsed = 0
				}
				phase := elapsed % konsoleBlinkFullCycle
				switch {
				case phase < konsoleBlinkPlateau:
					alpha = 1.0
					st.frameRepaintAfter = konsoleBlinkPlateau - phase
				case phase < konsoleBlinkHalfPeriod:
					u := float32(phase-konsoleBlinkPlateau) / float32(konsoleBlinkFadeDur)
					alpha = 1.0 - u*u*(3.0-2.0*u)
					st.frameRepaintNext = true
				case phase < konsoleBlinkHalfPeriod+konsoleBlinkPlateau:
					alpha = 0.0
					st.frameRepaintAfter = (konsoleBlinkHalfPeriod + konsoleBlinkPlateau) - phase
				default:
					u := float32(phase-(konsoleBlinkHalfPeriod+konsoleBlinkPlateau)) / float32(konsoleBlinkFadeDur)
					alpha = u * u * (3.0 - 2.0*u)
					st.frameRepaintNext = true
				}
			}

			drawRect := ui.Rect{
				X: st.left,
				Y: st.top,
				W: st.right - st.left,
				H: st.bottom - st.top,
			}
			st.frameRect = drawRect
			st.frameAlpha = alpha
			st.frameValid = alpha > 0.005

			if tab != nil {
				tab.recordAnimatedCursor(AnimatedCursorTelemetry{
					Rect:    drawRect,
					Target:  target,
					Alpha:   alpha,
					Gliding: st.gliding,
					Phase:    elapsed,
					Valid:   true,
				})
			}

			if st.frameRepaintNext {
				p.RepaintNext()
			} else if st.frameRepaintAfter > 0 {
				p.RepaintAfter(st.frameRepaintAfter)
			}

			if st.frameValid && c.Style == terminal.CursorBlock && c.Focused {
				p.Clip(c.Grid, 0, func() {
					p.Fill(st.frameRect, scaleCursorColorAlpha(c.Color, st.frameAlpha), 0)
				})
			}
			return
		}

		// CursorOver layer (v.overlay element): schedule matching frame wakeup so both layers stay in 100% lockstep!
		if st.frameRepaintNext {
			p.RepaintNext()
		} else if st.frameRepaintAfter > 0 {
			p.RepaintAfter(st.frameRepaintAfter)
		}
		if !st.frameValid {
			return
		}
		p.Clip(c.Grid, 0, func() {
			if c.Style == terminal.CursorBlock {
				if c.Focused {
					c.DrawText(p, st.frameRect, scaleCursorColorAlpha(c.TextColor, st.frameAlpha))
				} else {
					p.Border(st.frameRect, scaleCursorColorAlpha(c.Color, st.frameAlpha), 1, 0)
				}
				return
			}
			// CursorBar or CursorUnderline
			p.Fill(st.frameRect, scaleCursorColorAlpha(c.Color, st.frameAlpha), 0)
		})
	}
}
