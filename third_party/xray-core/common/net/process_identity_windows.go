//go:build windows

package net

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func CaptureProcessIdentity(source Destination) SourceProcessIdentity {
	pid, err := findProcessOwnerPID(source)
	if err != nil || pid <= 4 {
		return SourceProcessIdentity{Unresolved: true}
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return SourceProcessIdentity{Unresolved: true}
	}
	defer windows.CloseHandle(handle)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return SourceProcessIdentity{Unresolved: true}
	}
	if (creation.HighDateTime == 0 && creation.LowDateTime == 0) || exit.HighDateTime != 0 || exit.LowDateTime != 0 {
		return SourceProcessIdentity{Unresolved: true}
	}
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return SourceProcessIdentity{Unresolved: true}
	}
	path := filepath.ToSlash(windows.UTF16ToString(buffer[:size]))
	return SourceProcessIdentity{
		PID: int(pid), Name: strings.TrimSuffix(filepath.Base(path), ".exe"), AbsolutePath: path,
		StartedAt: uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime),
	}
}
