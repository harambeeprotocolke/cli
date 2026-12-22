//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// acquireInstanceLock creates (or opens) a named mutex. If the mutex
// already exists, another instance is running and we fail.
func acquireInstanceLock(path string) (func(), error) {
	name, err := windows.UTF16PtrFromString("Global\\HarambeeNodeSingleInstance")
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		// ERROR_ALREADY_EXISTS means another instance holds it.
		if err == windows.ERROR_ALREADY_EXISTS {
			return nil, fmt.Errorf("another Harambee node is already running")
		}
		return nil, fmt.Errorf("instance lock: %w", err)
	}
	release := func() { windows.CloseHandle(h) }
	return release, nil
}
