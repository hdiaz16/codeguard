//go:build windows

package instalacion

import "os"

// DirBase es la raíz per-usuario de CodeGuard: %LOCALAPPDATA% en Windows.
func DirBase() string { return os.Getenv("LOCALAPPDATA") }
