//go:build !windows

package instalacion

import (
	"os"
	"path/filepath"
)

// DirBase es la raíz per-usuario de CodeGuard: $XDG_DATA_HOME o
// ~/.local/share en Unix. "" si no se puede resolver absoluta.
func DirBase() string {
	if x := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(x) {
		return x
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	return filepath.Join(home, ".local", "share")
}
