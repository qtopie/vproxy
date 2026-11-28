//go:build windows

package internal

import "golang.org/x/sys/windows"

func isProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
