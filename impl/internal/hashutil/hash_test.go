package hashutil

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestDomainSeparation(t *testing.T) {
	cases := map[string]string{
		"pap.artifact.v1":   "49ade3eaed5c81a07ee5245b923abe3c629747f0eebe57a0052307d5965d5112",
		"pap.source.raw.v1": "8240a5313b027e89a99054c87e683a87d68f59dc566a40f16aa68edcbf1a81b7",
		"pap.package.v1":    "4cb73e2896d009395089ea045b54b15eea2bc4c03e519bc08dc0f619da308308",
	}
	for dom, exp := range cases {
		got := H(dom, []byte("hello"))
		h := sha256.Sum256([]byte{})
		_ = h
		if got != "sha256:"+exp {
			t.Fatalf("%s: got %s", dom, got)
		}
	}
}

func TestFramingAmbiguity(t *testing.T) {
	r1 := FrameRecord("x", [][]byte{[]byte("ab"), []byte("c")})
	r2 := FrameRecord("x", [][]byte{[]byte("a"), []byte("bc")})
	h1 := H("pap.test.v1", r1)
	h2 := H("pap.test.v1", r2)
	if h1 != "sha256:a4ff1eac1c490e25d4a23ef485f9219a4a51b2c370ba86ed20ba0d8e5c7334e5" {
		t.Fatal(h1)
	}
	if h2 != "sha256:19777dd70824683c8483961510324f7656c03378f3a4b64192e8bee7ff0ecff2" {
		t.Fatal(h2)
	}
	_ = hex.EncodeToString
}
