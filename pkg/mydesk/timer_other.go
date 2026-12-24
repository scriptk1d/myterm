//go:build !windows

/**
 * @file timer_other.go
 * @brief No-op high-resolution timer hooks on POSIX platforms (Linux `hrtimers` and macOS Mach timers already provide sub-millisecond precision).
 * @ingroup mydesk
 */
package mydesk

func beginHighResTimer() {}
func endHighResTimer()   {}
