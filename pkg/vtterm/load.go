/**
 * @file load.go
 * @brief Pure-Go VT initialization stub (zero external shared libraries or runtime downloads).
 * @ingroup vtterm
 */
package vtterm

// Load is a no-op retained for API compatibility; pkg/vtterm uses a 100% pure-Go VT state machine with zero external native libraries.
func Load() error { return nil }
