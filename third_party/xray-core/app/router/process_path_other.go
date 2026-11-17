//go:build !windows

package router

func equalProcessPath(left, right string) bool { return left == right }

func canonicalProcessPath(path string) (string, error) { return path, nil }
