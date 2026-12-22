//go:build !linux

package mesh

// Restrict needs Linux. Other systems are only for development.
func Restrict() error { return nil }
