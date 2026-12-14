//go:build windows

package scanner

import (
	"fmt"
	"syscall"
	"unsafe"
)

// AMSI result codes
const (
	AMSI_RESULT_CLEAN         = 0
	AMSI_RESULT_NOT_DETECTED  = 1
	AMSI_RESULT_BLOCKED_BY_ADMIN = 0x4000
	AMSI_RESULT_DETECTED      = 32768 // AMSI_RESULT_DETECTED
)

var (
	amsiDLL            *syscall.LazyDLL
	amsiInitialize     *syscall.LazyProc
	amsiUninitialize   *syscall.LazyProc
	amsiOpenSession    *syscall.LazyProc
	amsiCloseSession   *syscall.LazyProc
	amsiScanBufferProc *syscall.LazyProc
	amsiScanStringProc *syscall.LazyProc
)

func init() {
	amsiDLL = syscall.NewLazyDLL("amsi.dll")
	amsiInitialize = amsiDLL.NewProc("AmsiInitialize")
	amsiUninitialize = amsiDLL.NewProc("AmsiUninitialize")
	amsiOpenSession = amsiDLL.NewProc("AmsiOpenSession")
	amsiCloseSession = amsiDLL.NewProc("AmsiCloseSession")
	amsiScanBufferProc = amsiDLL.NewProc("AmsiScanBuffer")
	amsiScanStringProc = amsiDLL.NewProc("AmsiScanString")
}

type amsiContext uintptr
type amsiSession uintptr

func checkAMSIAvailable() bool {
	return amsiDLL.Load() == nil
}

func amsiScanBuffer(data []byte) (bool, string) {
	var ctx amsiContext
	var session amsiSession

	// Use a generic app name to avoid being fingerprinted
	appName, _ := syscall.UTF16PtrFromString("SigCheck")

	hr, _, _ := amsiInitialize.Call(
		uintptr(unsafe.Pointer(appName)),
		uintptr(unsafe.Pointer(&ctx)),
	)
	if hr != 0 {
		return false, fmt.Sprintf("AmsiInitialize failed: 0x%x", hr)
	}
	defer amsiUninitialize.Call(uintptr(ctx))

	hr, _, _ = amsiOpenSession.Call(
		uintptr(ctx),
		uintptr(unsafe.Pointer(&session)),
	)
	if hr != 0 {
		return false, fmt.Sprintf("AmsiOpenSession failed: 0x%x", hr)
	}
	defer amsiCloseSession.Call(uintptr(ctx), uintptr(session))

	var result uint32
	contentName, _ := syscall.UTF16PtrFromString("scan")

	hr, _, _ = amsiScanBufferProc.Call(
		uintptr(ctx),
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		uintptr(unsafe.Pointer(contentName)),
		uintptr(session),
		uintptr(unsafe.Pointer(&result)),
	)
	if hr != 0 {
		return false, fmt.Sprintf("AmsiScanBuffer failed: 0x%x", hr)
	}

	detected := result >= AMSI_RESULT_DETECTED
	threatName := "Clean"
	if detected {
		threatName = fmt.Sprintf("AMSI_DETECTED (result=%d)", result)
	}

	return detected, threatName
}
