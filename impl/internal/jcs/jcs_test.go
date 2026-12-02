package jcs

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestE9KeyOrder(t *testing.T) {
	out, err := Canonicalize([]byte(`{"a":1,"😀":2,"\ufffd":3,"A":4,"b":5}`))
	if err != nil {
		t.Fatal(err)
	}
	exp := `{"A":4,"a":1,"b":5,"😀":2,"�":3}`
	if string(out) != exp {
		t.Fatalf("got %s", out)
	}
	h := sha256.Sum256(out)
	if hex.EncodeToString(h[:]) != "9267454f732ed7ef9939b28dc1e451c88c2967ff4a6b1746bf638d313e72b508" {
		t.Fatal("hash mismatch")
	}
}

func TestE9StringEscape(t *testing.T) {
	out, err := Canonicalize([]byte(`{"s":"\u0001\t\n\"\\é😀"}`))
	if err != nil {
		t.Fatal(err)
	}
	exp := `{"s":"\u0001\t\n\"\\é😀"}`
	if string(out) != exp {
		t.Fatalf("got %s", out)
	}
	h := sha256.Sum256(out)
	if hex.EncodeToString(h[:]) != "9033f8f21bc1c3367ebcad55e2298bf113b63f9e5f21c20678de00e760c5ff5d" {
		t.Fatal("hash mismatch")
	}
}

func TestE9NumbersInvalid(t *testing.T) {
	for _, in := range []string{`9007199254740992`, `1.0`, `1e3`, `-0`} {
		_, err := Parse([]byte(in))
		if err == nil {
			t.Fatalf("expected error for %s", in)
		}
	}
}
