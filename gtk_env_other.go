//go:build !linux

/**
 * @file gtk_env_other.go
 * @brief No-op GUI environment pre-hook on Windows and macOS targets.
 * @ingroup app_entry
 */
package main

func preparePlatformGUIEnvironment() {}
