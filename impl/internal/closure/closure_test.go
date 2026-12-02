package closure

import (
	"testing"
)

func TestE3(t *testing.T) {
	files := []FileRec{
		{Path: "src/checks/digest.ts", Bytes: []byte("export const checkId = \"pap.check.digest-integrity/1\";\n")},
		{Path: "src/checks/source.ts", Bytes: []byte("export const spanCheck = true;\n")},
	}
	deps := []DepRec{
		{Name: "zod", Version: "3.23.8", Integrity: "sha512-9K5fXZ0G8p3oUo4WQ9m2l1v0B9m3r7Yqk1s2V4pL6c0="},
	}
	impl := Digest("checker", "pap.verifier.reference", "0.1.0", files, deps)
	if impl != "sha256:73f738b733b177c04597b0e6ab9c4d267059ea1556e6f943d543c252c5ef15c0" {
		t.Fatal(impl)
	}
}
