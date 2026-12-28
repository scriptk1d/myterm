// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

/**
 * @file changelog.go
 * @brief Concise visual changelog parser for GitHub Release notes — strips repetitive project/platform
 *        boilerplate, normalizes Markdown bullets & PR lines into short scannable items, and extracts
 *        the compare URL for scrollable UI rendering.
 * @ingroup updater
 */
package updater

import (
	"regexp"
	"strings"
)

// ChangelogItem represents one concise, UI-renderable change highlight in a release.
type ChangelogItem struct {
	Section string
	Title   string
	Summary string
}

// ParsedChangelog holds structured, concise release notes ready for a scrollable UI container.
type ParsedChangelog struct {
	Items           []ChangelogItem
	CompareURL      string
	FallbackSummary string
}

var (
	reMDLink       = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)
	rePRTail       = regexp.MustCompile(`\s+by\s+@[A-Za-z0-9_-]+\s+in\s+https?://\S+$`)
	reCommitURL    = regexp.MustCompile(`https?://github\.com/[^\s)]+/(?:pull|commit|compare)/[^\s)]+`)
	reHeading      = regexp.MustCompile(`^(#{1,4})\s+(.*)$`)
	reBulletPrefix = regexp.MustCompile(`^(?:[-*•+]|\d+\.)\s+(.*)$`)
)

// ParseConciseChangelog transforms raw GitHub Release Markdown into concise, scannable items,
// stripping generic project-description paragraphs and static Supported Platforms / Repository footers.
func ParseConciseChangelog(rawBody string, latestVersion string) ParsedChangelog {
	var out ParsedChangelog
	text := strings.ReplaceAll(strings.TrimSpace(rawBody), "\r\n", "\n")
	if text == "" {
		return out
	}

	lines := strings.Split(text, "\n")
	curSection := ""
	skipSection := false
	var plainParagraphs []string

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		// Extract "**Full Changelog**: https://..."
		low := strings.ToLower(line)
		if strings.Contains(low, "full changelog") && strings.Contains(low, "http") {
			if idx := strings.Index(line, "http"); idx >= 0 {
				u := strings.TrimRight(strings.TrimSpace(line[idx:]), ")*_` ")
				out.CompareURL = u
			}
			continue
		}

		// Skip static repository/license footer lines
		if strings.HasPrefix(low, "repository:") && strings.Contains(low, "github.com/") {
			continue
		}
		if strings.HasPrefix(low, "new contributors") || strings.HasPrefix(low, "* @") && strings.Contains(low, "made their first contribution") {
			continue
		}

		// Handle Markdown Headings
		if m := reHeading.FindStringSubmatch(line); len(m) == 3 {
			hdr := cleanInlineMarkdown(m[2])
			hdrLow := strings.ToLower(hdr)
			// Skip redundant top-level "myterm vX.Y.Z" heading
			if strings.HasPrefix(hdrLow, "myterm ") || hdrLow == "myterm" || hdrLow == "v"+NormalizeVersion(latestVersion) {
				skipSection = false
				continue
			}
			// Skip static platform/asset inventory sections
			if strings.Contains(hdrLow, "supported platforms") ||
				strings.Contains(hdrLow, "download") && strings.Contains(hdrLow, "checksum") ||
				strings.Contains(hdrLow, "new contributors") {
				skipSection = true
				continue
			}
			skipSection = false
			if hdrLow == "what's changed" || hdrLow == "whats changed" || hdrLow == "changelog" || hdrLow == "changes" {
				curSection = ""
			} else {
				curSection = truncateRunes(hdr, 48)
			}
			continue
		}

		if skipSection {
			continue
		}

		// Skip the static generic project intro paragraph injected by older release templates
		if strings.Contains(line, "100% Pure-Go, Zero-CGO") && strings.Contains(line, "Multi-Protocol Terminal") {
			continue
		}

		// Parse bullet items
		if bm := reBulletPrefix.FindStringSubmatch(line); len(bm) == 2 {
			item := parseSingleBullet(bm[1], curSection)
			if item.Title != "" || item.Summary != "" {
				out.Items = append(out.Items, item)
			}
			continue
		}

		cleanedPara := cleanInlineMarkdown(line)
		if cleanedPara != "" && cleanedPara != "---" {
			plainParagraphs = append(plainParagraphs, truncateRunes(cleanedPara, 160))
		}
	}

	if len(out.Items) == 0 && len(plainParagraphs) > 0 {
		for _, p := range plainParagraphs {
			out.Items = append(out.Items, ChangelogItem{
				Summary: p,
			})
		}
	}
	if len(out.Items) == 0 && out.CompareURL != "" {
		out.FallbackSummary = out.CompareURL
	}
	return out
}

func parseSingleBullet(raw string, section string) ChangelogItem {
	s := strings.TrimSpace(raw)
	s = rePRTail.ReplaceAllString(s, "")

	var title, summary string
	// Check for "**Bold Lead**: description" or "**Bold Lead** — description"
	if strings.HasPrefix(s, "**") {
		if endBold := strings.Index(s[2:], "**"); endBold >= 0 {
			lead := strings.TrimSpace(s[2 : 2+endBold])
			rest := strings.TrimSpace(s[2+endBold+2:])
			// Strip parenthetical package path clutter from title like "Feature (`pkg/foo`, `pkg/bar`)" -> "Feature"
			lead = stripTrailingPkgList(lead)
			rest = strings.TrimLeft(rest, ":：—–- ")
			if rest != "" {
				title = cleanInlineMarkdown(lead)
				summary = cleanInlineMarkdown(rest)
			} else {
				summary = cleanInlineMarkdown(lead)
			}
		}
	}

	if title == "" && summary == "" {
		cleaned := cleanInlineMarkdown(s)
		// Also split conventional commit "feat(mydesk): short summary" cleanly!
		if colonIdx := strings.Index(cleaned, ": "); colonIdx > 0 && colonIdx <= 32 {
			title = strings.TrimSpace(cleaned[:colonIdx])
			summary = strings.TrimSpace(cleaned[colonIdx+2:])
		} else {
			summary = cleaned
		}
	}

	return ChangelogItem{
		Section: section,
		Title:   truncateRunes(title, 56),
		Summary: truncateRunes(summary, 150),
	}
}

func stripTrailingPkgList(lead string) string {
	idx := strings.LastIndex(lead, "(")
	if idx > 4 && strings.HasSuffix(lead, ")") {
		inner := lead[idx+1 : len(lead)-1]
		if strings.Contains(inner, "pkg/") || strings.Contains(inner, "internal/") || strings.Contains(inner, "`") {
			return strings.TrimSpace(lead[:idx])
		}
	}
	return lead
}

func cleanInlineMarkdown(s string) string {
	// Replace [text](url) with text
	s = reMDLink.ReplaceAllString(s, "$1")
	s = reCommitURL.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "**", "")
	s = strings.ReplaceAll(s, "__", "")
	s = strings.ReplaceAll(s, "`", "")
	// Collapse repeated spaces
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(r[:maxRunes-1])) + "…"
}
