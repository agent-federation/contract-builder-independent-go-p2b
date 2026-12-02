package hashutil

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

func H(domain string, octets []byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(octets)
	return "sha256:" + fmt.Sprintf("%x", h.Sum(nil))
}

func HRaw(domain string, octets []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(octets)
	return h.Sum(nil)
}

// Framing
func U32be(n int) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(n))
	return b
}

func FrameRecord(tag string, parts [][]byte) []byte {
	out := []byte{}
	// tag length
	out = append(out, U32be(len(tag))...)
	out = append(out, []byte(tag)...)
	out = append(out, U32be(len(parts))...)
	for _, p := range parts {
		out = append(out, U32be(len(p))...)
		out = append(out, p...)
	}
	return out
}

func FrameRecords(records [][]byte) []byte {
	out := []byte{}
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}
