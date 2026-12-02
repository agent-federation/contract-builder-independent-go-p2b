// Package jsonx implements the strict I-JSON parser and the RFC 8785 (JCS)
// canonical serializer profile that PAP v0.1 requires (RFC §4.10, §5.3.1).
//
// The parser is deliberately independent of encoding/json: PAP rejects inputs
// that a lenient parser would accept (duplicate object keys, non-integer number
// tokens, lone surrogates, BOMs, trailing data), and the canonicalizer must
// sort object members by UTF-16 code unit order, which encoding/json does not
// do. No third-party dependency is used anywhere in this package.
package jsonx

import (
	"errors"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// Value is a parsed JSON value under the PAP I-JSON subset:
// nil, bool, string, int64, *Array, *Object. Floats are not representable;
// the parser rejects any number token that is not a canonical integer.
type Value interface{}

// Array preserves element order.
type Array struct{ Items []Value }

// Object preserves insertion order of members; the parser guarantees keys are
// unique within each object.
type Object struct {
	Keys []string
	Vals []Value
}

// Get returns the value for key and whether it exists.
func (o *Object) Get(key string) (Value, bool) {
	for i, k := range o.Keys {
		if k == key {
			return o.Vals[i], true
		}
	}
	return nil, false
}

// Len returns the number of members.
func (o *Object) Len() int { return len(o.Keys) }

// Options bounds parsing (RFC §4.3.4).
type Options struct {
	MaxDepth        int // JSON nesting depth limit (default 64)
	MaxStringBytes  int // maximum decoded string length in bytes (default 16 MiB)
	MaxTotalBytes   int // maximum input length in bytes (0 = unlimited)
}

const (
	defaultMaxDepth       = 64
	defaultMaxStringBytes = 16 * 1024 * 1024
)

var (
	ErrBOM          = errors.New("jsonx: input begins with a UTF-8 BOM")
	ErrTrailingData = errors.New("jsonx: trailing data after JSON value")
	ErrDuplicateKey = errors.New("jsonx: duplicate object member name")
	ErrDepth        = errors.New("jsonx: nesting depth limit exceeded")
	ErrBadNumber    = errors.New("jsonx: number token is not a canonical integer in range")
	ErrBadString    = errors.New("jsonx: invalid string (control character or lone surrogate)")
	ErrBadUTF8      = errors.New("jsonx: input is not valid UTF-8")
	ErrSyntax       = errors.New("jsonx: syntax error")
)

type parser struct {
	data   []byte
	pos    int
	depth  int
	opts   Options
}

// Parse parses data under the strict PAP I-JSON subset. It rejects a BOM,
// trailing data, duplicate keys, control characters in strings, lone
// surrogates and any number token that is not an integer literal matching
// -?(0|[1-9][0-9]*) within [-(2^53-1), 2^53-1] (so -0, 1.0, 1e3 are invalid).
func Parse(data []byte, opts Options) (Value, error) {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return nil, ErrBOM
	}
	if !utf8.Valid(data) {
		return nil, ErrBadUTF8
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = defaultMaxDepth
	}
	if opts.MaxStringBytes <= 0 {
		opts.MaxStringBytes = defaultMaxStringBytes
	}
	if opts.MaxTotalBytes > 0 && len(data) > opts.MaxTotalBytes {
		return nil, fmt.Errorf("jsonx: input exceeds %d bytes", opts.MaxTotalBytes)
	}
	p := &parser{data: data, opts: opts}
	p.skipWS()
	v, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, ErrTrailingData
	}
	return v, nil
}

func (p *parser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) parseValue() (Value, error) {
	if p.pos >= len(p.data) {
		return nil, ErrSyntax
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.parseObject()
	case c == '[':
		return p.parseArray()
	case c == '"':
		return p.parseString()
	case c == 't':
		return p.parseLit("true", true)
	case c == 'f':
		return p.parseLit("false", false)
	case c == 'n':
		return p.parseLit("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.parseNumber()
	default:
		return nil, ErrSyntax
	}
}

func (p *parser) parseLit(lit string, v Value) (Value, error) {
	if p.pos+len(lit) > len(p.data) || string(p.data[p.pos:p.pos+len(lit)]) != lit {
		return nil, ErrSyntax
	}
	p.pos += len(lit)
	return v, nil
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > p.opts.MaxDepth {
		return ErrDepth
	}
	return nil
}

func (p *parser) parseObject() (Value, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	obj := &Object{}
	p.pos++ // '{'
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, ErrSyntax
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		ks, ok := key.(string)
		if !ok {
			return nil, ErrSyntax
		}
		for _, k := range obj.Keys {
			if k == ks {
				return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, ks)
			}
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, ErrSyntax
		}
		p.pos++
		p.skipWS()
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		obj.Keys = append(obj.Keys, ks)
		obj.Vals = append(obj.Vals, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, ErrSyntax
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, ErrSyntax
		}
	}
}

func (p *parser) parseArray() (Value, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	arr := &Array{}
	p.pos++ // '['
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		p.skipWS()
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		arr.Items = append(arr.Items, v)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, ErrSyntax
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return arr, nil
		default:
			return nil, ErrSyntax
		}
	}
}

func (p *parser) parseString() (Value, error) {
	// Fast scan for the closing quote, validating as we go.
	p.pos++ // opening quote
	start := p.pos
	var sb []byte // only used when escapes are present
	usedSB := false
	flush := func() {
		if !usedSB {
			sb = append([]byte{}, p.data[start:p.pos]...)
			usedSB = true
		}
	}
	for {
		if p.pos >= len(p.data) {
			return nil, ErrSyntax
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			var out []byte
			if usedSB {
				out = sb
			} else {
				out = p.data[start : p.pos-1]
			}
			if len(out) > p.opts.MaxStringBytes {
				return nil, fmt.Errorf("jsonx: string exceeds %d bytes", p.opts.MaxStringBytes)
			}
			return string(out), nil
		case c == '\\':
			flush()
			p.pos++
			if p.pos >= len(p.data) {
				return nil, ErrSyntax
			}
			e := p.data[p.pos]
			p.pos++
			switch e {
			case '"', '\\', '/':
				sb = append(sb, e)
			case 'b':
				sb = append(sb, 0x08)
			case 'f':
				sb = append(sb, 0x0C)
			case 'n':
				sb = append(sb, 0x0A)
			case 'r':
				sb = append(sb, 0x0D)
			case 't':
				sb = append(sb, 0x09)
			case 'u':
				r, err := p.parseHex4()
				if err != nil {
					return nil, err
				}
				if utf16.IsSurrogate(rune(r)) {
					// Must be a high surrogate followed by \uXXXX low surrogate.
					if p.pos+2 <= len(p.data) && p.data[p.pos] == '\\' && p.data[p.pos+1] == 'u' {
						p.pos += 2
						r2, err := p.parseHex4()
						if err != nil {
							return nil, err
						}
						comb := utf16.DecodeRune(rune(r), rune(r2))
						if comb == utf8.RuneError {
							return nil, ErrBadString
						}
						sb = utf8.AppendRune(sb, comb)
					} else {
						return nil, ErrBadString
					}
				} else {
					sb = utf8.AppendRune(sb, rune(r))
				}
			default:
				return nil, ErrSyntax
			}
		case c < 0x20:
			return nil, ErrBadString
		default:
			if usedSB {
				sb = append(sb, c)
			}
			p.pos++
		}
	}
}

func (p *parser) parseHex4() (int32, error) {
	if p.pos+4 > len(p.data) {
		return 0, ErrSyntax
	}
	var v int32
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var d int32
		switch {
		case c >= '0' && c <= '9':
			d = int32(c - '0')
		case c >= 'a' && c <= 'f':
			d = int32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int32(c-'A') + 10
		default:
			return 0, ErrSyntax
		}
		v = v*16 + d
	}
	p.pos += 4
	return v, nil
}

func (p *parser) parseNumber() (Value, error) {
	start := p.pos
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	// integer part: 0 or [1-9][0-9]*
	if p.pos >= len(p.data) {
		return nil, ErrBadNumber
	}
	if p.data[p.pos] == '0' {
		p.pos++
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return nil, ErrBadNumber
	}
	// PAP §5.3.1: fraction or exponent spelling is invalid; so is -0.
	if p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '.', 'e', 'E':
			return nil, ErrBadNumber
		}
	}
	tok := string(p.data[start:p.pos])
	if tok == "-0" {
		return nil, ErrBadNumber
	}
	// Range check within [-(2^53-1), 2^53-1]. 2^53-1 has 16 digits, so any
	// 17-digit token is out of range, and a 16-digit token is compared with
	// the bound as a string (the digits are canonical, so this is exact).
	neg := tok[0] == '-'
	digits := tok
	if neg {
		digits = tok[1:]
	}
	const maxInt = "9007199254740991"
	if len(digits) > len(maxInt) || (len(digits) == len(maxInt) && digits > maxInt) {
		return nil, ErrBadNumber
	}
	var n int64
	for i := 0; i < len(digits); i++ {
		n = n*10 + int64(digits[i]-'0')
	}
	if neg {
		n = -n
	}
	return n, nil
}
