//go:build !windows

package net

func CaptureProcessIdentity(source Destination) SourceProcessIdentity {
	pid, name, path, err := FindProcess(source)
	return SourceProcessIdentity{PID: pid, Name: name, AbsolutePath: path, Unresolved: err != nil}
}
