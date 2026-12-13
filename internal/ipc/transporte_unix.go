//go:build !windows

package ipc

import (
	"net"
	"os"
	"path/filepath"
	"time"
)

// En Unix el transporte es un socket de dominio Unix en el directorio de
// runtime del usuario (XDG_RUNTIME_DIR, modo 0700 por especificación) o, si
// no existe, en el temporal con nombre por uid. El socket se crea con
// permisos 0600: solo el usuario actual puede conectar, equivalente al
// DACL de solo-usuario del named pipe en Windows.
// CODEGUARD_PIPE sustituye la ruta entera (pruebas e instancias aisladas).
func PipeName() (string, error) {
	if p := os.Getenv("CODEGUARD_PIPE"); p != "" {
		return p, nil
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "codeguard-"+itoa(os.Getuid())+".sock"), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Listen abre el socket Unix con permisos 0600. Un socket huérfano de un
// daemon muerto se retira solo si nadie responde en él.
func Listen() (net.Listener, error) {
	name, err := PipeName()
	if err != nil {
		return nil, err
	}
	if conn, err := net.DialTimeout("unix", name, 200*time.Millisecond); err == nil {
		conn.Close()
		return nil, &net.OpError{Op: "listen", Net: "unix", Addr: &net.UnixAddr{Name: name, Net: "unix"}, Err: os.ErrExist}
	}
	_ = os.Remove(name)
	l, err := net.Listen("unix", name)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func dialPipe(name string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", name, timeout)
}
