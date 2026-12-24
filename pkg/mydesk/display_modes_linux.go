//go:build linux

/**
 * @file display_modes_linux.go
 * @brief Linux X11 `xrandr` display resolution mode discovery and live resolution switching for MyDesk Hosts.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"myterm/pkg/sysfallback"
)

func parseXrandrOutputsAndModes(raw string) (outputs []string, modesByOut map[string][]ResolutionMode) {
	modesByOut = make(map[string][]ResolutionMode)
	curOut := ""
	seenPerOut := make(map[string]map[string]bool)

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if len(line) == 0 {
			continue
		}
		isIndented := line[0] == ' ' || line[0] == '\t'
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if !isIndented {
			if len(fields) >= 2 && fields[1] == "connected" {
				curOut = fields[0]
				outputs = append(outputs, curOut)
				seenPerOut[curOut] = make(map[string]bool)
			} else {
				curOut = ""
			}
			continue
		}
		if curOut == "" {
			continue
		}
		tok := fields[0]
		parts := strings.SplitN(tok, "x", 2)
		if len(parts) != 2 {
			continue
		}
		// Strip trailing interlace suffix like "1920x1080i"
		hPart := strings.TrimRight(parts[1], "iI")
		w, errW := strconv.Atoi(parts[0])
		h, errH := strconv.Atoi(hPart)
		if errW != nil || errH != nil || w < 800 || h < 600 {
			continue
		}
		key := fmt.Sprintf("%dx%d", w, h)
		if seenPerOut[curOut][key] {
			continue
		}
		seenPerOut[curOut][key] = true
		modesByOut[curOut] = append(modesByOut[curOut], ResolutionMode{
			Width:  w,
			Height: h,
			Label:  fmt.Sprintf("%d x %d", w, h),
		})
	}
	return outputs, modesByOut
}

func selectXrandrOutput(outputs []string, sourceDisplay string) string {
	if len(outputs) == 0 {
		return ""
	}
	src := strings.TrimSpace(strings.ToLower(sourceDisplay))
	if strings.HasPrefix(src, "screen:") {
		if idx, err := strconv.Atoi(strings.TrimPrefix(src, "screen:")); err == nil && idx >= 0 && idx < len(outputs) {
			return outputs[idx]
		}
	}
	return outputs[0]
}

// ListHostDisplayModes queries connected X11 output modes via `xrandr` when an X11 session is active.
func ListHostDisplayModes(sourceDisplay, x11Display string) []ResolutionMode {
	if os.Getenv("WAYLAND_DISPLAY") != "" && strings.TrimSpace(x11Display) == "" {
		return nil
	}
	disp := strings.TrimSpace(x11Display)
	if disp == "" {
		disp = strings.TrimSpace(os.Getenv("DISPLAY"))
	}
	if disp == "" {
		return nil
	}
	bin, ok := sysfallback.LookupHostBinary("xrandr")
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--query")
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Env = append(os.Environ(), "DISPLAY="+disp)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	outputs, modesByOut := parseXrandrOutputsAndModes(string(out))
	targetOut := selectXrandrOutput(outputs, sourceDisplay)
	modes := modesByOut[targetOut]
	sort.Slice(modes, func(i, j int) bool {
		pi := modes[i].Width * modes[i].Height
		pj := modes[j].Width * modes[j].Height
		if pi != pj {
			return pi > pj
		}
		return modes[i].Width > modes[j].Width
	})
	if len(modes) > 12 {
		modes = modes[:12]
	}
	return modes
}

// SwitchHostDisplayResolution switches an X11 monitor's resolution via `xrandr --output <out> --mode <WxH>`.
func SwitchHostDisplayResolution(sourceDisplay, x11Display string, width, height int) error {
	if width < 640 || height < 480 {
		return fmt.Errorf("mydesk: invalid target display resolution %dx%d", width, height)
	}
	disp := strings.TrimSpace(x11Display)
	if disp == "" {
		disp = strings.TrimSpace(os.Getenv("DISPLAY"))
	}
	if disp == "" {
		return errors.New("mydesk: host OS display resolution switching requires X11 DISPLAY")
	}
	bin, ok := sysfallback.LookupHostBinary("xrandr")
	if !ok {
		return errors.New("mydesk: xrandr utility not installed on Linux host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	qCmd := exec.CommandContext(ctx, bin, "--query")
	sysfallback.HideSubprocessWindow(qCmd)
	qCmd.Env = append(os.Environ(), "DISPLAY="+disp)
	qOut, err := qCmd.Output()
	if err != nil {
		return fmt.Errorf("mydesk: xrandr query failed: %w", err)
	}
	outputs, _ := parseXrandrOutputsAndModes(string(qOut))
	targetOut := selectXrandrOutput(outputs, sourceDisplay)
	if targetOut == "" {
		return errors.New("mydesk: no connected X11 display output found")
	}
	modeStr := fmt.Sprintf("%dx%d", width, height)
	sCmd := exec.CommandContext(ctx, bin, "--output", targetOut, "--mode", modeStr)
	sysfallback.HideSubprocessWindow(sCmd)
	sCmd.Env = append(os.Environ(), "DISPLAY="+disp)
	if comb, sErr := sCmd.CombinedOutput(); sErr != nil {
		return fmt.Errorf("mydesk: xrandr switch %s -> %s failed: %s", targetOut, modeStr, strings.TrimSpace(string(comb)))
	}
	return nil
}
