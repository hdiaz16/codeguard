//go:build !windows

package pipeline_test

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// En Unix el equivalente al Job Object es el grupo de procesos: el daemon
// de prueba corre en su propio grupo y el cleanup lo mata entero.
func contenerDaemon(t *testing.T, c *exec.Cmd) {
	t.Helper()
	// El grupo se fija antes de Start en arrancarDaemon; aquí solo se
	// garantiza la limpieza del grupo completo.
	t.Cleanup(func() {
		if c.Process != nil {
			_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		}
	})
}

func dialPipePrueba(pipe string, espera time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", pipe, espera)
}

func nombrePipePrueba(nombre string, pid int) string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("codeguard-verificacion-%s-%d.sock", nombre, pid))
}
