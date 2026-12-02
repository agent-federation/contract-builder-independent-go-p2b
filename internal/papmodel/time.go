package papmodel

import (
	"fmt"
	"strings"
	"time"
)

// ParsePAPTime parses the PAP v0.1 timestamp grammar (RFC §9.8): an
// intentionally restricted RFC 3339 profile — uppercase `T` required, offset
// either uppercase `Z` or numeric ±HH:MM, optional fraction of 1–9 digits,
// no leap seconds (`:60` rejected).
func ParsePAPTime(s string) (time.Time, error) {
	// Layout: YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)
	fail := func(why string) (time.Time, error) {
		return time.Time{}, fmt.Errorf("invalid PAP timestamp %q: %s", s, why)
	}
	if len(s) < 20 {
		return fail("too short")
	}
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return fail("expected YYYY-MM-DDTHH:MM:SS with uppercase T")
	}
	d := func(i, j int) (int, error) {
		v := 0
		for _, c := range []byte(s[i:j]) {
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("non-digit")
			}
			v = v*10 + int(c-'0')
		}
		return v, nil
	}
	year, err := d(0, 4)
	if err != nil {
		return fail("bad year")
	}
	month, err := d(5, 7)
	if err != nil {
		return fail("bad month")
	}
	day, err := d(8, 10)
	if err != nil {
		return fail("bad day")
	}
	hour, err := d(11, 13)
	if err != nil {
		return fail("bad hour")
	}
	minute, err := d(14, 16)
	if err != nil {
		return fail("bad minute")
	}
	second, err := d(17, 19)
	if err != nil {
		return fail("bad second")
	}
	if second == 60 {
		return fail("leap second rejected")
	}
	rest := s[19:]
	var frac string
	if strings.HasPrefix(rest, ".") {
		i := 1
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		frac = rest[1:i]
		if len(frac) < 1 || len(frac) > 9 {
			return fail("fraction must be 1-9 digits")
		}
		rest = rest[i:]
	}
	var offset time.Duration
	switch {
	case rest == "Z":
		// UTC
	case len(rest) == 6 && (rest[0] == '+' || rest[0] == '-') && rest[3] == ':':
		oh, err := d(1, 3)
		if err != nil || oh > 23 {
			return fail("bad offset hour")
		}
		om, err := d(4, 6)
		if err != nil || om > 59 {
			return fail("bad offset minute")
		}
		offset = time.Duration(oh)*time.Hour + time.Duration(om)*time.Minute
		if rest[0] == '-' {
			offset = -offset
		}
	default:
		return fail("offset must be uppercase Z or ±HH:MM")
	}
	if month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59 {
		return fail("component out of range")
	}
	loc := time.FixedZone("pap-offset", int(offset/time.Second))
	t := time.Date(year, time.Month(month), day, hour, minute, second, 0, loc)
	// Reject non-normalized dates (e.g. 2026-02-30).
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
		return fail("date does not exist")
	}
	var nanos int
	if frac != "" {
		padded := (frac + "000000000")[:9]
		for _, c := range padded {
			nanos = nanos*10 + int(c-'0')
		}
	}
	return time.Date(year, time.Month(month), day, hour, minute, second, nanos, loc), nil
}

// RenderPAPTime renders t as the PAP report spelling: normalized UTC with an
// uppercase Z, fraction preserved with trailing zeros stripped.
func RenderPAPTime(t time.Time) string {
	u := t.UTC()
	base := u.Format("2006-01-02T15:04:05")
	nanos := u.Nanosecond()
	if nanos == 0 {
		return base + "Z"
	}
	frac := fmt.Sprintf("%09d", nanos)
	frac = strings.TrimRight(frac, "0")
	return base + "." + frac + "Z"
}
