package tun

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// lx: SPEC 224. Windows Firewall refuses a rule for a short (8.3) path, and
// matches a process by the real path of its image: a rule for a symlink, a
// junction or a bare command name is added but never works. So the rule needs
// the path with all of them resolved.
func firewallApplicationPath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return realPath(path), nil
}

// lx: SPEC 224. Falls back to the long form of the path, then to the path
// itself: a volume without a drive letter has no DOS name to resolve to.
func realPath(path string) string {
	file, err := os.Open(path)
	if err == nil {
		defer file.Close()
		resolved, err := readWindowsPath(func(buffer *uint16, size uint32) (uint32, error) {
			return windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), buffer, size, 0)
		})
		if err == nil {
			if share, isUNC := strings.CutPrefix(resolved, `\\?\UNC\`); isUNC {
				return `\\` + share
			}
			return strings.TrimPrefix(resolved, `\\?\`)
		}
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	resolved, err := readWindowsPath(func(buffer *uint16, size uint32) (uint32, error) {
		return windows.GetLongPathName(pathPtr, buffer, size)
	})
	if err != nil {
		return path
	}
	return resolved
}

func readWindowsPath(read func(buffer *uint16, size uint32) (uint32, error)) (string, error) {
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := read(&buffer[0], uint32(len(buffer)))
	if err != nil {
		return "", err
	}
	if int(n) >= len(buffer) {
		return "", windows.ERROR_INSUFFICIENT_BUFFER
	}
	return windows.UTF16ToString(buffer[:n]), nil
}
