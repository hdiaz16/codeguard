//go:build windows

package pipeline_test

import (
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

func dialPipePrueba(pipe string, espera time.Duration) (net.Conn, error) {
	return winio.DialPipe(pipe, &espera)
}

func nombrePipePrueba(nombre string, pid int) string {
	return fmt.Sprintf(`\\.\pipe\codeguard-verificacion-%s-%d`, nombre, pid)
}
