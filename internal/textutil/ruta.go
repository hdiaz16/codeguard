package textutil

import "strings"

// ASlash normaliza una ruta a separador '/'. A diferencia de
// filepath.ToSlash —que solo convierte el separador del sistema donde
// corre—, convierte AMBOS separadores: una ruta Windows reportada por un
// motor debe normalizar igual en Linux, y viceversa. Sin esto, las
// huellas y baselines difieren entre máquinas.
func ASlash(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
}

// RelSlash devuelve p relativa a root si p cae dentro de root, comparando
// con separador '/' y sin distinguir mayúsculas cuando la ruta es de forma
// Windows (C:/…). Devuelve ok=false si no cae dentro. Permite parsear
// capturas de motores Windows corriendo en Linux y viceversa.
func RelSlash(root, p string) (string, bool) {
	r := strings.TrimSuffix(ASlash(root), "/")
	f := ASlash(p)
	if r == "" || f == "" {
		return "", false
	}
	if f == r {
		return ".", true
	}
	if len(f) > len(r)+1 && f[len(r)] == '/' && strings.EqualFold(f[:len(r)], r) {
		return f[len(r)+1:], true
	}
	return "", false
}
