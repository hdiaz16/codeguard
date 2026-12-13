//go:build windows

package ipc

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

// PipeName devuelve \\.\pipe\codeguard-<SID del usuario actual>.
// CODEGUARD_PIPE lo sustituye entero (pruebas e instancias aisladas).
func PipeName() (string, error) {
	if p := os.Getenv("CODEGUARD_PIPE"); p != "" {
		if !strings.HasPrefix(p, `\\.\pipe\`) {
			p = `\\.\pipe\` + p
		}
		return p, nil
	}
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return `\\.\pipe\codeguard-` + u.Uid, nil
}

// Listen abre el pipe con DACL que solo admite al usuario actual.
func Listen() (net.Listener, error) {
	name, err := PipeName()
	if err != nil {
		return nil, err
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: fmt.Sprintf("D:P(A;;GA;;;%s)", u.Uid),
		InputBufferSize:    1 << 20,
		OutputBufferSize:   1 << 20,
	})
}

func dialPipe(name string, timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(name, &timeout)
}
