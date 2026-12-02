package lf

import (
	"unicode/utf8"
)

func containsNUL(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

func NormalizeInputBytes(b []byte, normalization string) []byte {
	if normalization == "none" {
		return b
	}
	// lf
	if containsNUL(b) {
		return b
	}
	if !utf8.Valid(b) {
		return b
	}
	out := make([]byte, 0, len(b))
	i := 0
	for i < len(b) {
		if b[i] == '\r' {
			out = append(out, '\n')
			if i+1 < len(b) && b[i+1] == '\n' {
				i += 2
			} else {
				i++
			}
		} else {
			out = append(out, b[i])
			i++
		}
	}
	return out
}

func LfNormalizeText(b []byte) []byte {
	// CRLF/CR -> LF for text (extension closure)
	s := string(b)
	out := make([]byte, 0, len(b))
	i := 0
	for i < len(b) {
		if b[i] == '\r' {
			out = append(out, '\n')
			if i+1 < len(b) && b[i+1] == '\n' {
				i += 2
			} else {
				i++
			}
		} else {
			out = append(out, b[i])
			i++
		}
	}
	_ = s
	return out
}
