//go:build !windows

package internal

import "os"

func isProcessElevated() bool {
	return os.Geteuid() == 0
}
