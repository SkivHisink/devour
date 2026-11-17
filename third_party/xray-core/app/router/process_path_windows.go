//go:build windows

package router

import (
	"errors"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var compareProcessPathOrdinal = windows.NewLazySystemDLL("kernel32.dll").NewProc("CompareStringOrdinal")

// Match the same ordinal Windows path identity used by the agent contract and
// WFP application IDs. Unicode EqualFold has a different equivalence relation.
func equalProcessPath(left, right string) bool {
	if left == right {
		return true
	}
	lhs, err := windows.UTF16FromString(left)
	if err != nil {
		return false
	}
	rhs, err := windows.UTF16FromString(right)
	if err != nil {
		return false
	}
	result, _, _ := compareProcessPathOrdinal.Call(
		uintptr(unsafe.Pointer(&lhs[0])), uintptr(len(lhs)-1),
		uintptr(unsafe.Pointer(&rhs[0])), uintptr(len(rhs)-1), 1)
	return result == 2 // CSTR_EQUAL
}

// Resolve only process-image metadata. The chosen path was already frozen as a
// canonical DOS filename during native admission and is never followed again.
// Unavailable metadata is unresolved, never a positive bypass or an inverse
// direct route.
func canonicalProcessPath(path string) (string, error) {
	path = strings.ReplaceAll(path, "/", `\`)
	if strings.HasPrefix(path, `\\?\`) {
		path = strings.TrimPrefix(path, `\\?\`)
	}
	if len(path) < 8 || path[1:3] != `:\` || !strings.EqualFold(path[len(path)-4:], ".exe") {
		return "", errors.New("process executable path unavailable")
	}
	// Use extended DOS spelling so the admitted 1024-unit path bound does
	// not depend on the machine's optional legacy MAX_PATH policy.
	encoded, err := windows.UTF16PtrFromString(`\\?\` + path)
	if err != nil {
		return "", err
	}
	file, err := windows.CreateFile(encoded, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(file)
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(file, &information); err != nil {
		return "", err
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return "", errors.New("process executable is a directory")
	}
	buffer := make([]uint16, 32768)
	length, err := windows.GetFinalPathNameByHandle(file, &buffer[0], uint32(len(buffer)), 0)
	if err != nil || length == 0 || length >= uint32(len(buffer)) {
		return "", errors.New("final process executable path unavailable")
	}
	final := strings.TrimPrefix(windows.UTF16ToString(buffer[:length]), `\\?\`)
	if len(final) < 8 || final[1:3] != `:\` {
		return "", errors.New("final process executable is not drive-absolute")
	}
	if !equalProcessPath(filepath.ToSlash(path), filepath.ToSlash(final)) {
		return "", errors.New("process image alias has uncertain loaded identity")
	}
	return filepath.ToSlash(final), nil
}
