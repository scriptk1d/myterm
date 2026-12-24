//go:build !windows

/**
 * @file encoding_other.go
 * @brief Non-Windows stub deferring remote Windows output transcoding to pure-Go `golang.org/x/text/encoding` tables.
 * @ingroup sysfallback
 */
package sysfallback

func decodeLocalWindowsActiveCodePage(_ []byte) (string, bool) {
	return "", false
}
