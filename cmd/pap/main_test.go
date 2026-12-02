package main

import (
	"bytes"
	"crypto/sha256"
	"os"
	"encoding/hex"
	"testing"
)

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func TestJCSKeyOrder(t *testing.T) {
	raw := []byte(`{"a":1,"😀":2,"\ufffd":3,"A":4,"b":5}`)
	v, err := parseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := jcs(v)
	if err != nil {
		t.Fatal(err)
	}
	exp := `{"A":4,"a":1,"b":5,"😀":2,"�":3}`
	if string(jb) != exp {
		t.Fatalf("got %q want %q", string(jb), exp)
	}
	if sha256Hex(jb) != "sha256:9267454f732ed7ef9939b28dc1e451c88c2967ff4a6b1746bf638d313e72b508" {
		t.Fatalf("hash mismatch: %s", sha256Hex(jb))
	}
}

func TestJCSStringEscaping(t *testing.T) {
	raw := []byte(`{"s":"\u0001\t\n\"\u005c\u00e9\ud83d\ude00"}`) // not exact maybe
	_ = raw
	// build value manually
	m := map[string]any{"s": "\x01\t\n\"\\é😀"}
	jb, err := jcs(m)
	if err != nil {
		t.Fatal(err)
	}
	exp := `{"s":"\u0001\t\n\"\\é😀"}`
	if string(jb) != exp {
		t.Fatalf("got %q want %q", string(jb), exp)
	}
	if sha256Hex(jb) != "sha256:9033f8f21bc1c3367ebcad55e2298bf113b63f9e5f21c20678de00e760c5ff5d" {
		t.Fatalf("hash mismatch: %s", sha256Hex(jb))
	}
}

func TestDomainSeparation(t *testing.T) {
	cases := []struct {
		domain string
		exp    string
	}{
		{"pap.artifact.v1", "sha256:49ade3eaed5c81a07ee5245b923abe3c629747f0eebe57a0052307d5965d5112"},
		{"pap.source.raw.v1", "sha256:8240a5313b027e89a99054c87e683a87d68f59dc566a40f16aa68edcbf1a81b7"},
		{"pap.package.v1", "sha256:4cb73e2896d009395089ea045b54b15eea2bc4c03e519bc08dc0f619da308308"},
	}
	for _, c := range cases {
		got := H(c.domain, []byte("hello"))
		if got != c.exp {
			t.Fatalf("%s: got %s want %s", c.domain, got, c.exp)
		}
	}
}

func TestFramingAmbiguity(t *testing.T) {
	r1 := frameRecord("x", [][]byte{[]byte("ab"), []byte("c")})
	r2 := frameRecord("x", [][]byte{[]byte("a"), []byte("bc")})
	d1 := H("pap.test.v1", r1)
	d2 := H("pap.test.v1", r2)
	if d1 != "sha256:a4ff1eac1c490e25d4a23ef485f9219a4a51b2c370ba86ed20ba0d8e5c7334e5" {
		t.Fatalf("d1 %s", d1)
	}
	if d2 != "sha256:19777dd70824683c8483961510324f7656c03378f3a4b64192e8bee7ff0ecff2" {
		t.Fatalf("d2 %s", d2)
	}
}

func TestInputNormalization(t *testing.T) {
	raw := []byte("a: 1\r\nb: 2\r\n")
	norm := normalizeInput(raw, "lf")
	hexnorm := hex.EncodeToString(norm)
	if hexnorm != "613a20310a623a20320a" {
		t.Fatalf("norm hex %s", hexnorm)
	}
	// per-file digest
	fr := frameRecord("input", [][]byte{[]byte("inputs/crlf.yml"), norm})
	d := H("pap.input.file.v1", fr)
	if d != "sha256:2633064c5d3066746beae7416e97e87816fe9b031c6f57af4c9b02ca1c00453b" {
		t.Fatalf("per-file %s", d)
	}
	// set digest
	buf := append([]byte{}, fr...)
	sd := H("pap.input.set.v1", buf)
	if sd != "sha256:92e9ec329516a5672fc40fd0b4474f2a2fd7790d87817c37b772af3347df2021" {
		t.Fatalf("set %s", sd)
	}
}

func TestQuoteDigest(t *testing.T) {
	// source bytes from base
	data, err := os.ReadFile("../../pap/fixtures/pap-v0.1/F01-unchanged/sources/acme-policy.md")
	if err != nil {
		t.Skip(err)
	}
	extracted := data[24:76]
	d := H("pap.quote.v1", extracted)
	if d != "sha256:619cb81063fff535c31b93b66e274e6df0a1cef4582d17c7a6362c98fac48909" {
		t.Fatalf("quote %s", d)
	}
	if len(extracted) != 52 {
		t.Fatalf("len %d", len(extracted))
	}
}

func TestCheckerIdentityVector(t *testing.T) {
	// Build checker closure per E.3
	buf := bytes.Buffer{}
	// extension record
	buf.Write(frameRecord("extension", [][]byte{[]byte("checker"), []byte("pap.verifier.reference"), []byte("0.1.0")}))
	// file records sorted by path
	f1 := []byte("export const checkId = \"pap.check.digest-integrity/1\";\n")
	f2 := []byte("export const spanCheck = true;\n")
	buf.Write(frameRecord("file", [][]byte{[]byte("src/checks/digest.ts"), f1}))
	buf.Write(frameRecord("file", [][]byte{[]byte("src/checks/source.ts"), f2}))
	// dependency
	buf.Write(frameRecord("dependency", [][]byte{[]byte("zod"), []byte("3.23.8"), []byte("sha512-9K5fXZ0G8p3oUo4WQ9m2l1v0B9m3r7Yqk1s2V4pL6c0=")}))
	impl := H("pap.extension.closure.v1", buf.Bytes())
	if impl != "sha256:73f738b733b177c04597b0e6ab9c4d267059ea1556e6f943d543c252c5ef15c0" {
		t.Fatalf("impl %s", impl)
	}
	// checker identity
	idObj := map[string]any{
		"id":                 "pap.verifier.reference",
		"version":            "0.1.0",
		"implementationDigest": impl,
	}
	jb, _ := jcs(idObj)
	ci := H("pap.checker.identity.v1", jb)
	if ci != "sha256:15a0b0149dc95f7b9711e7b28fc4189ed8539b03ffd2c96e967205316d75963f" {
		t.Fatalf("checker identity %s", ci)
	}
}

func TestPackageIdentityVector(t *testing.T) {
	// read canonical manifest bytes from RFC? Use base manifest file and compare jcs
	data, err := os.ReadFile("../../pap/fixtures/pap-v0.1/F01-unchanged/assurance-package.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := parseJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := jcs(v)
	if err != nil {
		t.Fatal(err)
	}
	pid := H("pap.package.v1", jb)
	if pid != "sha256:77a8d1d0882428efdfa5bfc38faa1ff7ba772aff9373b9e6135a8bb744119020" {
		t.Fatalf("package identity %s", pid)
	}
}

func TestInvalidNumbers(t *testing.T) {
	for _, s := range []string{"9007199254740992", "1.0", "1e3", "-0"} {
		raw := []byte(s)
		// wrap as number in JSON
		v, err := parseJSON([]byte(raw))
		if err != nil {
			// parseJSON of bare number? parseJSON expects JSON value; number is valid JSON
		}
		_, err = jcs(v)
		if err == nil {
			t.Fatalf("expected error for %s", s)
		}
	}
	// valid
	for _, s := range []string{"9007199254740991", "-9007199254740991"} {
		v, _ := parseJSON([]byte(s))
		_, err := jcs(v)
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", s, err)
		}
	}
}
