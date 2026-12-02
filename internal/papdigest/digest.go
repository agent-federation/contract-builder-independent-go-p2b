// Package papdigest implements the PAP v0.1 digest model (RFC §5.2):
// domain-separated SHA-256, length-prefixed record framing, LF input
// normalization and the digest string spelling.
package papdigest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sort"
	"unicode/utf8"
)

// Domains (RFC §5.2 table).
const (
	DomainPackage        = "pap.package.v1"
	DomainArtifact       = "pap.artifact.v1"
	DomainSourceRaw      = "pap.source.raw.v1"
	DomainInputFile      = "pap.input.file.v1"
	DomainInputSet       = "pap.input.set.v1"
	DomainExtensionClose = "pap.extension.closure.v1"
	DomainCheckerIdent   = "pap.checker.identity.v1"
	DomainCheckRecord    = "pap.check.record.v1"
	DomainClaims         = "pap.claims.v1"
	DomainReport         = "pap.report.v1"
	DomainTrustPolicy    = "pap.trust-policy.v1"
	DomainQuote          = "pap.quote.v1"
)

// H computes H(domain, octets) = SHA-256(ASCII(domain) ‖ 0x00 ‖ octets) and
// returns it in the PAP digest spelling `sha256:<64 lowercase hex>`.
func H(domain string, octets []byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0x00})
	h.Write(octets)
	return "sha256:" + hexLower(h.Sum(nil))
}

func hexLower(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0xF]
	}
	return string(out)
}

// Frame encodes one length-prefixed record (RFC §5.2):
//
//	u32be tagLength, tag, u32be partCount, partCount × (u32be partLength, part)
func Frame(tag string, parts ...[]byte) []byte {
	out := make([]byte, 0, 4+len(tag)+4)
	out = binary.BigEndian.AppendUint32(out, uint32(len(tag)))
	out = append(out, tag...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(parts)))
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// InputRecord returns the framed input record for one input file.
func InputRecord(path string, normalizedBytes []byte) []byte {
	return Frame("input", []byte(path), normalizedBytes)
}

// NormalizedInputBytes applies the LF normalization rules of RFC §5.6:
// NUL octet or invalid UTF-8 ⇒ raw bytes; otherwise CRLF and lone CR become LF.
func NormalizedInputBytes(raw []byte, normalization string) []byte {
	if normalization == "none" {
		return raw
	}
	if hasNUL(raw) || !utf8.Valid(raw) {
		return raw
	}
	return lfNormalize(raw)
}

func hasNUL(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

func lfNormalize(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '\r' {
			if i+1 < len(b) && b[i+1] == '\n' {
				continue // CRLF collapses to the following LF
			}
			out = append(out, '\n') // lone CR becomes LF
			continue
		}
		out = append(out, c)
	}
	return out
}

// LFText normalizes CRLF/CR to LF for text used in closure records.
func LFText(b []byte) []byte { return lfNormalize(b) }

// Base64Std returns standard (RFC 4648 §4) base64.
func Base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// ClaimKindOrder is the fixed order in which declared claim kinds are listed
// (RFC §8.2 subjectDigests table; Appendix D.5 enum order).
var ClaimKindOrder = []string{"provenance", "relations", "producerReport", "reviews"}

// IsDigest reports whether s is a well-formed PAP digest string.
func IsDigest(s string) bool {
	if len(s) != 7+64 || s[:7] != "sha256:" {
		return false
	}
	for i := 7; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// SortStrings sorts a copy of s ascending by byte order and returns it.
func SortStrings(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

// CheckDigestFormat returns an error when a declared digest field is invalid
// (RFC §5.2: the verifier rejects any other algorithm identifier).
func CheckDigestFormat(what, s string) error {
	if !IsDigest(s) {
		return fmt.Errorf("%s: not a sha256:<64 lowercase hex> digest", what)
	}
	return nil
}
