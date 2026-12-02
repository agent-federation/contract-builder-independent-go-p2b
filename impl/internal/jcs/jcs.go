package jcs

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Value types: nil, bool, int64, string, []interface{}, map[string]interface{}
type Parser struct {
	s string
	i int
}

func Parse(data []byte) (interface{}, error) {
	p := &Parser{s: string(data)}
	v, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.i != len(p.s) {
		return nil, fmt.Errorf("trailing data")
	}
	return v, nil
}

func (p *Parser) skipWS() {
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			p.i++
		} else {
			break
		}
	}
}

func (p *Parser) parseValue() (interface{}, error) {
	p.skipWS()
	if p.i >= len(p.s) {
		return nil, fmt.Errorf("unexpected EOF")
	}
	c := p.s[p.i]
	switch {
	case c == '{':
		return p.parseObject()
	case c == '[':
		return p.parseArray()
	case c == '"':
		return p.parseString()
	case c == 't' || c == 'f':
		return p.parseBool()
	case c == 'n':
		return p.parseNull()
	default:
		if c == '-' || (c >= '0' && c <= '9') {
			return p.parseNumber()
		}
		return nil, fmt.Errorf("unexpected char %q", c)
	}
}

func (p *Parser) parseNull() (interface{}, error) {
	if strings.HasPrefix(p.s[p.i:], "null") {
		p.i += 4
		return nil, nil
	}
	return nil, fmt.Errorf("expected null")
}

func (p *Parser) parseBool() (interface{}, error) {
	if strings.HasPrefix(p.s[p.i:], "true") {
		p.i += 4
		return true, nil
	}
	if strings.HasPrefix(p.s[p.i:], "false") {
		p.i += 5
		return false, nil
	}
	return nil, fmt.Errorf("expected bool")
}

func (p *Parser) parseString() (string, error) {
	if p.s[p.i] != '"' {
		return "", fmt.Errorf("expected string")
	}
	p.i++
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '"' {
			p.i++
			s := b.String()
			if !validUnicodeScalars(s) {
				return "", fmt.Errorf("invalid unicode")
			}
			return s, nil
		}
		if c < 0x20 {
			return "", fmt.Errorf("unescaped control")
		}
		if c == '\\' {
			p.i++
			if p.i >= len(p.s) {
				return "", fmt.Errorf("bad escape")
			}
			esc := p.s[p.i]
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
				p.i++
			case 'b':
				b.WriteByte('\b')
				p.i++
			case 'f':
				b.WriteByte('\f')
				p.i++
			case 'n':
				b.WriteByte('\n')
				p.i++
			case 't':
				b.WriteByte('\t')
				p.i++
			case 'r':
				b.WriteByte('\r')
				p.i++
			case 'u':
				if p.i+4 >= len(p.s) {
					return "", fmt.Errorf("bad unicode escape")
				}
				hex := p.s[p.i+1 : p.i+5]
				cp, err := strconv.ParseUint(hex, 16, 32)
				if err != nil {
					return "", fmt.Errorf("bad unicode escape")
				}
				p.i += 5
				// handle surrogate pairs
				r := rune(cp)
				if r >= 0xD800 && r <= 0xDBFF {
					// high surrogate; expect low
					if p.i+6 <= len(p.s) && p.s[p.i] == '\\' && p.s[p.i+1] == 'u' {
						hex2 := p.s[p.i+2 : p.i+6]
						cp2, err := strconv.ParseUint(hex2, 16, 32)
						if err == nil {
							r2 := rune(cp2)
							if r2 >= 0xDC00 && r2 <= 0xDFFF {
								// valid pair
								ru := utf16.DecodeRune(r, r2)
								b.WriteRune(ru)
								p.i += 6
								continue
							}
						}
					}
					return "", fmt.Errorf("lone surrogate")
				}
				if r >= 0xDC00 && r <= 0xDFFF {
					return "", fmt.Errorf("lone surrogate")
				}
				b.WriteRune(r)
			default:
				return "", fmt.Errorf("unknown escape")
			}
		} else {
			// validate UTF-8
			r, size := utf8.DecodeRuneInString(p.s[p.i:])
			if r == utf8.RuneError && size == 1 {
				return "", fmt.Errorf("invalid utf8")
			}
			b.WriteRune(r)
			p.i += size
		}
	}
	return "", fmt.Errorf("unterminated string")
}

func validUnicodeScalars(s string) bool {
	for _, r := range s {
		if r == 0xFFFD {
			// could be literal replacement char; allowed? I-JSON strings can contain U+FFFD. We'll allow.
		}
		if r >= 0xD800 && r <= 0xDFFF {
			return false
		}
	}
	return true
}

func (p *Parser) parseNumber() (interface{}, error) {
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if (c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' {
			p.i++
		} else {
			break
		}
	}
	tok := p.s[start:p.i]
	// validate integer token only
	if !isIntegerToken(tok) {
		return nil, fmt.Errorf("invalid number token: %s", tok)
	}
	// range check
	// parse
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("number parse error")
	}
	if n > 9007199254740991 || n < -9007199254740991 {
		return nil, fmt.Errorf("number out of safe integer range")
	}
	// reject -0
	if tok == "-0" {
		return nil, fmt.Errorf("negative zero")
	}
	return n, nil
}

func isIntegerToken(tok string) bool {
	if tok == "" {
		return false
	}
	s := tok
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	if s[0] == '0' {
		if len(s) != 1 {
			return false
		}
	} else {
		for _, c := range s {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	// no decimal/exponent
	return true
}

func (p *Parser) parseArray() ([]interface{}, error) {
	p.i++ // [
	p.skipWS()
	arr := []interface{}{}
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return arr, nil
	}
	for {
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)
		p.skipWS()
		if p.i >= len(p.s) {
			return nil, fmt.Errorf("unterminated array")
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == ']' {
			p.i++
			break
		}
		return nil, fmt.Errorf("expected , or ]")
	}
	return arr, nil
}

func (p *Parser) parseObject() (map[string]interface{}, error) {
	p.i++ // {
	p.skipWS()
	obj := map[string]interface{}{}
	seen := map[string]bool{}
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return obj, nil
	}
	for {
		p.skipWS()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, fmt.Errorf("expected key")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate key")
		}
		seen[key] = true
		p.skipWS()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, fmt.Errorf("expected colon")
		}
		p.i++
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		obj[key] = v
		p.skipWS()
		if p.i >= len(p.s) {
			return nil, fmt.Errorf("unterminated object")
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == '}' {
			p.i++
			break
		}
		return nil, fmt.Errorf("expected , or }")
	}
	return obj, nil
}

// Canonicalize parses and re-serializes.
func Canonicalize(data []byte) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return Marshal(v), nil
}

func Marshal(v interface{}) []byte {
	var b strings.Builder
	marshalValue(&b, v)
	return []byte(b.String())
}

func marshalValue(b *strings.Builder, v interface{}) {
	switch val := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if val {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case int64:
		b.WriteString(strconv.FormatInt(val, 10))
	case int:
		b.WriteString(strconv.FormatInt(int64(val), 10))
	case float64:
		b.WriteString(strconv.FormatInt(int64(val), 10))
	case string:
		b.WriteString(escapeString(val))
	case []interface{}:
		b.WriteByte('[')
		for i, e := range val {
			if i > 0 {
				b.WriteByte(',')
			}
			marshalValue(b, e)
		}
		b.WriteByte(']')
	case map[string]interface{}:
		b.WriteByte('{')
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return utf16Less(keys[i], keys[j])
		})
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(escapeString(k))
			b.WriteByte(':')
			marshalValue(b, val[k])
		}
		b.WriteByte('}')
	default:
		rv := reflect.ValueOf(val)
		if rv.Kind() == reflect.Slice {
			b.WriteByte('[')
			for i := 0; i < rv.Len(); i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				marshalValue(b, rv.Index(i).Interface())
			}
			b.WriteByte(']')
			return
		}
		if rv.Kind() == reflect.Map {
			b.WriteByte('{')
			keys := rv.MapKeys()
			// sort keys as strings
			sks := make([]string, 0, len(keys))
			for _, k := range keys {
				sks = append(sks, k.String())
			}
			sort.Strings(sks)
			for i, k := range sks {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(escapeString(k))
				b.WriteByte(':')
				marshalValue(b, rv.MapIndex(reflect.ValueOf(k)).Interface())
			}
			b.WriteByte('}')
			return
		}
		// shouldn't happen
	}
}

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

func escapeString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(fmt.Sprintf(`\u%04x`, r))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
