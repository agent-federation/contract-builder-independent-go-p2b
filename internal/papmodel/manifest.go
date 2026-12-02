// Package papmodel holds the typed views and validation of PAP v0.1 inputs:
// the package manifest (Appendix A), claim files (Appendix D) and the trust
// policy (Appendix B). Validation is hand-rolled against the normative
// schemas so failure diagnostics are explicit and deterministic.
package papmodel

import (
	"fmt"
	"regexp"
	"strings"

	"papverify/internal/jsonx"
)

// Issue is a validation failure with a stable diagnostic code.
type Issue struct {
	Code   string // pap.* diagnostic code
	Detail string
}

// Path grammar (RFC §4.3.1).
func ValidPath(p string) bool {
	if p == "" || len(p) > 255 {
		return false
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return false
	}
	segs := strings.Split(p, "/")
	if len(segs) > 16 {
		return false
	}
	for _, s := range segs {
		if s == "" || len(s) > 255 {
			return false
		}
		if s == "." || s == ".." {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

var (
	reCheckID     = regexp.MustCompile(`^pap\.check\.[a-z0-9-]+/[0-9]+$`)
	reVersionNum  = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	rePapVersion  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	reFeature     = regexp.MustCompile(`^pap\.[a-z0-9.-]+$`)
	reExtName     = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9-]+)+$`)
	rePolicyID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	reKeyID       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reIdentity    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}$`)
	reEd25519Key = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// CheckIDVersionSuffix returns the version suffix of a check id ("1" for
// "pap.check.x/1").
func CheckIDVersionSuffix(id string) (string, bool) {
	i := strings.LastIndex(id, "/")
	if i < 0 {
		return "", false
	}
	return id[i+1:], true
}

// Manifest is the typed, validated view of assurance-package.json.
type Manifest struct {
	Raw        jsonx.Value // parsed manifest value (for JCS/package identity)
	PapVersion string

	PackageID    string
	PackageTitle string
	CreatedAt    string
	ProducerName string
	ProducerVer  string

	BuildEngineVersion      string
	BuildManifestVersion    string
	BuildInputDigest        string // declared producer claim, never trusted
	BuildNormalizedInputDgt  string // declared, compared by digest-integrity
	HasBuildNormalizedInput  bool

	Artifacts []ArtifactEntry
	Inputs    []InputEntry
	Sources   []SourceEntry
	Claims    []ClaimRef // in fixed kind order (provenance, relations, producerReport, reviews)
	ProfileID string
	ProfileVersion string
	ProfileClosureDigest string

	CheckSpecs []CheckSpec

	RequiredFeatures []string
	Extensions       []Extension
}

type ArtifactEntry struct {
	ID        string
	Path      string
	MediaType string
	Bytes     int64
	Digest    string
}

type InputEntry struct {
	ID           string
	Path         string
	MediaType    string
	Digest       string
	Normalization string // "lf" | "none"
}

type SourceEntry struct {
	ID        string
	Path      string // empty when referenced-only
	HasPath   bool
	MediaType string
	Digest    string
}

type ClaimRef struct {
	Kind   string // provenance | relations | producerReport | reviews
	Path   string
	Digest string
}

type CheckSpec struct {
	ID       string
	Version  string
	Required bool
}

type Extension struct {
	Name     string
	Version  string
	Critical bool
}

// RequiredCheck reports whether the package declares checkID required
// (required defaults to true).
func (m *Manifest) RequiredCheck(checkID string) bool {
	for _, cs := range m.CheckSpecs {
		if cs.ID == checkID {
			return cs.Required
		}
	}
	return false
}

// SourceByID resolves a declared source id.
func (m *Manifest) SourceByID(id string) (SourceEntry, bool) {
	for _, s := range m.Sources {
		if s.ID == id {
			return s, true
		}
	}
	return SourceEntry{}, false
}

// ClaimByKind resolves a declared claim kind.
func (m *Manifest) ClaimByKind(kind string) (ClaimRef, bool) {
	for _, c := range m.Claims {
		if c.Kind == kind {
			return c, true
		}
	}
	return ClaimRef{}, false
}

func str(v jsonx.Value) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func integer(v jsonx.Value) (int64, bool) {
	n, ok := v.(int64)
	return n, ok
}

func boolean(v jsonx.Value) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func obj(v jsonx.Value) (*jsonx.Object, bool) {
	o, ok := v.(*jsonx.Object)
	return o, ok
}

func arr(v jsonx.Value) (*jsonx.Array, bool) {
	a, ok := v.(*jsonx.Array)
	return a, ok
}

// expectMembers validates that object o contains only the allowed member names
// and returns unknown-field issues for anything else.
func expectMembers(what string, o *jsonx.Object, allowed ...string) []Issue {
	set := map[string]bool{}
	for _, a := range allowed {
		set[a] = true
	}
	var out []Issue
	for _, k := range o.Keys {
		if !set[k] {
			out = append(out, Issue{Code: "pap.package.unknown-field",
				Detail: fmt.Sprintf("%s: unknown field %q", what, k)})
		}
	}
	return out
}

func schemaIssue(format string, args ...any) Issue {
	return Issue{Code: "pap.package.schema", Detail: fmt.Sprintf(format, args...)}
}

func digestIssue(where string) Issue {
	return schemaIssue("%s: digest must be sha256:<64 lowercase hex>", where)
}

func checkDigestField(issues *[]Issue, where, d string) {
	if !isDigest(d) {
		*issues = append(*issues, digestIssue(where))
	}
}

func isDigest(s string) bool {
	if len(s) != 71 || s[:7] != "sha256:" {
		return false
	}
	for i := 7; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// validatedPath checks the §4.3.1 grammar and the per-class root prefix,
// producing pap.package.path-invalid (never pap.package.schema) on violation.
func validatedPath(issues *[]Issue, where, p, root string) bool {
	if !ValidPath(p) {
		*issues = append(*issues, Issue{Code: "pap.package.path-invalid",
			Detail: fmt.Sprintf("%s: path %q violates the PAP path grammar", where, p)})
		return false
	}
	if !strings.HasPrefix(p, root) {
		*issues = append(*issues, Issue{Code: "pap.package.path-invalid",
			Detail: fmt.Sprintf("%s: path %q does not start with %s", where, p, root)})
		return false
	}
	return true
}
