package jsonx

import (
	"fmt"
	"sort"
	"strconv"
	"unicode/utf16"
)

// Canonical serializes v as RFC 8785 JCS over the PAP I-JSON subset:
// no whitespace, object members sorted by UTF-16 code unit order, minimal
// string escaping, integers in plain decimal. The input must be a Value from
// Parse (or built with the helpers in build.go).
func Canonical(v Value) ([]byte, error) {
	var out []byte
	out, err := appendValue(out, v, 0)
	return out, err
}

const maxCanonicalDepth = 128

func appendValue(out []byte, v Value, depth int) ([]byte, error) {
	if depth > maxCanonicalDepth {
		return nil, fmt.Errorf("jsonx: value too deep to canonicalize")
	}
	switch t := v.(type) {
	case nil:
		return append(out, "null"...), nil
	case bool:
		if t {
			return append(out, "true"...), nil
		}
		return append(out, "false"...), nil
	case string:
		return appendCanonicalString(out, t), nil
	case int64:
		return append(out, strconv.FormatInt(t, 10)...), nil
	case int:
		return append(out, strconv.FormatInt(int64(t), 10)...), nil
	case *Array:
		out = append(out, '[')
		for i, it := range t.Items {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			out, err = appendValue(out, it, depth+1)
			if err != nil {
				return nil, err
			}
		}
		return append(out, ']'), nil
	case *Object:
		idx := make([]int, len(t.Keys))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, b int) bool {
			return utf16Less(t.Keys[idx[a]], t.Keys[idx[b]])
		})
		out = append(out, '{')
		for i, j := range idx {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendCanonicalString(out, t.Keys[j])
			out = append(out, ':')
			var err error
			out, err = appendValue(out, t.Vals[j], depth+1)
			if err != nil {
				return nil, err
			}
		}
		return append(out, '}'), nil
	default:
		return nil, fmt.Errorf("jsonx: unsupported value type %T", v)
	}
}

// utf16Less reports whether a sorts before b by UTF-16 code unit order,
// as JCS requires (RFC 8785 §3.2.3).
func utf16Less(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func appendCanonicalString(out []byte, s string) []byte {
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			out = append(out, '\\', '"')
		case c == '\\':
			out = append(out, '\\', '\\')
		case c == 0x08:
			out = append(out, '\\', 'b')
		case c == 0x09:
			out = append(out, '\\', 't')
		case c == 0x0A:
			out = append(out, '\\', 'n')
		case c == 0x0C:
			out = append(out, '\\', 'f')
		case c == 0x0D:
			out = append(out, '\\', 'r')
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0',
				lowerHex(c>>4), lowerHex(c&0xF))
		default:
			out = append(out, c)
		}
	}
	return append(out, '"')
}

func lowerHex(b byte) byte {
	if b < 10 {
		return '0' + b
	}
	return 'a' + b - 10
}
