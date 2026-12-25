// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file gosafe.go
 * @brief Panic-isolated goroutine launcher preventing an unexpected fault in one background task
 *        from crashing unrelated sessions or the desktop UI process.
 * @ingroup sysfallback
 */
package sysfallback

import (
	"log"
	"runtime/debug"
)

// GoSafe runs fn in a new goroutine with panic recovery and optional structured callback reporting.
func GoSafe(label string, onPanic func(label string, recovered any, stack []byte), fn func()) {
	if fn == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				stk := debug.Stack()
				if onPanic != nil {
					onPanic(label, r, stk)
				} else {
					log.Printf("[gosafe:%s] recovered panic: %v\n%s", label, r, string(stk))
				}
			}
		}()
		fn()
	}()
}
