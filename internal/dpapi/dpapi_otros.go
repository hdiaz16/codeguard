//go:build !windows

package dpapi

import "errors"

// Fuera de Windows no hay DPAPI. Fail-closed: jamás guardar un secreto en
// claro fingiendo que está protegido. La clave de release vive en la
// máquina Windows de release, como decidió el diseño original.
var errNoDisponible = errors.New("dpapi: solo disponible en Windows")

func Proteger(data, entropia []byte) ([]byte, error)    { return nil, errNoDisponible }
func Desproteger(data, entropia []byte) ([]byte, error) { return nil, errNoDisponible }
