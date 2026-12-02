package verify

import (
	"testing"

	"pap-verifier/internal/pkg"
)

func TestF01Pass(t *testing.T) {
	p, err := pkg.Load("/workspace/contract-builder-independent-go-p2b/pap/fixtures/pap-v0.1/F01-unchanged")
	if err != nil {
		t.Fatal(err)
	}
	report, exit := VerifyPackage(p, Opts{TrustPolicy: "/workspace/contract-builder-independent-go-p2b/pap/fixtures/pap-v0.1/trust-policy/unsigned-valid.json", Now: "2026-11-02T00:00:00Z"}, "2026-11-02T00:00:00Z")
	if report["verdict"] != "PASS" {
		t.Fatalf("verdict %v", report["verdict"])
	}
	if exit != 0 {
		t.Fatalf("exit %d", exit)
	}
}

func TestF02Fail(t *testing.T) {
	p, err := pkg.Load("/workspace/contract-builder-independent-go-p2b/pap/fixtures/pap-v0.1/F02-artifact-byte")
	if err != nil {
		t.Fatal(err)
	}
	report, exit := VerifyPackage(p, Opts{TrustPolicy: "/workspace/contract-builder-independent-go-p2b/pap/fixtures/pap-v0.1/trust-policy/unsigned-valid.json", Now: "2026-11-02T00:00:00Z"}, "2026-11-02T00:00:00Z")
	if report["verdict"] != "FAIL" {
		t.Fatalf("verdict %v", report["verdict"])
	}
	if exit != 1 {
		t.Fatalf("exit %d", exit)
	}
}
