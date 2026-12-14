//go:build !windows

package scanner

// Stubs for non-Windows platforms where AMSI is not available
func checkAMSIAvailable() bool                    { return false }
func amsiScanBuffer(data []byte) (bool, string)   { return false, "" }
