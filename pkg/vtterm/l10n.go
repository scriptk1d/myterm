/**
 * @file l10n.go
 * @brief Self-contained 4-language context-menu and clipboard permission strings for the pure-Go GPU terminal view.
 * @ingroup vtterm
 */
package vtterm

import "strings"

type termStrings struct {
	copyLabel          string
	pasteLabel         string
	selectAllLabel     string
	clearTerminalLabel string
	clipReadTitle      string
	clipReadAllow      string
	clipReadDeny       string
	clipReadEmpty      string
}

func localStrings(localeTag string) termStrings {
	tag := strings.ToLower(strings.TrimSpace(localeTag))
	switch {
	case strings.HasPrefix(tag, "zh-tw"), strings.HasPrefix(tag, "zh-hk"), strings.HasPrefix(tag, "zh-hant"):
		return termStrings{
			copyLabel:          "複製",
			pasteLabel:         "貼上",
			selectAllLabel:     "全選",
			clearTerminalLabel: "清除終端機",
			clipReadTitle:      "允許程式讀取剪貼簿？",
			clipReadAllow:      "允許",
			clipReadDeny:       "拒絕",
			clipReadEmpty:      "（剪貼簿為空）",
		}
	case strings.HasPrefix(tag, "zh"):
		return termStrings{
			copyLabel:          "复制",
			pasteLabel:         "粘贴",
			selectAllLabel:     "全选",
			clearTerminalLabel: "清屏",
			clipReadTitle:      "允许程序读取剪贴板？",
			clipReadAllow:      "允许",
			clipReadDeny:       "拒绝",
			clipReadEmpty:      "（剪贴板为空）",
		}
	case strings.HasPrefix(tag, "ja"):
		return termStrings{
			copyLabel:          "コピー",
			pasteLabel:         "貼り付け",
			selectAllLabel:     "すべて選択",
			clearTerminalLabel: "画面をクリア",
			clipReadTitle:      "クリップボードの読み取りを許可しますか？",
			clipReadAllow:      "許可",
			clipReadDeny:       "拒否",
			clipReadEmpty:      "（クリップボードは空です）",
		}
	default:
		return termStrings{
			copyLabel:          "Copy",
			pasteLabel:         "Paste",
			selectAllLabel:     "Select All",
			clearTerminalLabel: "Clear Terminal",
			clipReadTitle:      "Allow program to read clipboard?",
			clipReadAllow:      "Allow",
			clipReadDeny:       "Deny",
			clipReadEmpty:      "(Clipboard is empty)",
		}
	}
}

func (s termStrings) Copy() string               { return s.copyLabel }
func (s termStrings) Paste() string              { return s.pasteLabel }
func (s termStrings) SelectAll() string          { return s.selectAllLabel }
func (s termStrings) ClearTerminal() string      { return s.clearTerminalLabel }
func (s termStrings) ClipboardRead() string      { return s.clipReadTitle }
func (s termStrings) ClipboardReadAllow() string { return s.clipReadAllow }
func (s termStrings) ClipboardReadDeny() string  { return s.clipReadDeny }
func (s termStrings) ClipboardReadEmpty() string { return s.clipReadEmpty }
