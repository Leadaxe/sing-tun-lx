package tun

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// lx: SPEC 224. The path of the firewall rule is the real one, however the
// core was started.
func TestFirewallRealPath(t *testing.T) {
	root := realPath(t.TempDir())
	directory := filepath.Join(root, "a long directory name")
	require.NoError(t, os.Mkdir(directory, 0o755))
	long := filepath.Join(directory, "a long program name.exe")
	require.NoError(t, os.WriteFile(long, nil, 0o755))
	require.Equal(t, long, realPath(long))

	t.Run("short", func(t *testing.T) {
		longPtr, err := windows.UTF16PtrFromString(long)
		require.NoError(t, err)
		short, err := readWindowsPath(func(buffer *uint16, size uint32) (uint32, error) {
			return windows.GetShortPathName(longPtr, buffer, size)
		})
		require.NoError(t, err)
		if short == long {
			t.Skip("the volume has no short names")
		}
		require.Equal(t, long, realPath(short))
	})
	t.Run("junction", func(t *testing.T) {
		junction := filepath.Join(root, "junction")
		output, err := exec.Command("cmd", "/c", "mklink", "/J", junction, directory).CombinedOutput()
		require.NoError(t, err, string(output))
		require.Equal(t, long, realPath(filepath.Join(junction, filepath.Base(long))))
	})
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(root, "link.exe")
		if err := os.Symlink(long, link); err != nil {
			t.Skip(err)
		}
		require.Equal(t, long, realPath(link))
	})
	t.Run("missing", func(t *testing.T) {
		missing := filepath.Join(root, "missing.exe")
		require.Equal(t, missing, realPath(missing))
	})
}
