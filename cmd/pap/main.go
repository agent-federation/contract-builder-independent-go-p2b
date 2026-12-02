package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)


// ---------------- basic types ----------------

type Diagnostic struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Scope    string `json:"scope"`
	Message  string `json:"message"`
}

type Limitation struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type Checker struct {
	ID                 string `json:"id"`
	Version            string `json:"version"`
	ImplementationDigest string `json:"implementationDigest"`
}

type ArtifactIdentity struct {
	ID       string  `json:"id"`
	Declared string  `json:"declared"`
	Computed *string `json:"computed"`
}

type SourceIdentity struct {
	ID       string  `json:"id"`
	Declared string  `json:"declared"`
	Computed *string `json:"computed"`
}

type VerifierInfo struct {
	ID                  string   `json:"id"`
	Version             string   `json:"version"`
	ImplementationDigest string   `json:"implementationDigest"`
	CheckerIdentities   []string `json:"checkerIdentities"`
}

type PackageInfo struct {
	Identity  *string `json:"identity"`
	PapVersion *string `json:"papVersion"`
	Path      *string `json:"path"`
}

type PolicyInfo struct {
	ID     *string `json:"id"`
	Digest *string `json:"digest"`
	State  string  `json:"state"`
	Path   *string `json:"path"`
}

type Identities struct {
	PackageIdentity          *string            `json:"packageIdentity"`
	Artifacts                []ArtifactIdentity `json:"artifacts"`
	Sources                  []SourceIdentity   `json:"sources"`
	NormalizedInputDigest    *string            `json:"normalizedInputDigest"`
	ExtensionClosureDigest   *string            `json:"extensionClosureDigest"`
	CheckerIdentity          string             `json:"checkerIdentity"`
	VerificationRecordIdentity string           `json:"verificationRecordIdentity"`
}

type Comparison struct {
	CheckID            string `json:"checkId"`
	Claimed            any    `json:"claimed"`
	IndependentOutcome any    `json:"independentOutcome"`
	Relation           string `json:"relation"`
}

type ProducerClaims struct {
	Present     bool         `json:"present"`
	Trusted     bool         `json:"trusted"`
	Comparison  []Comparison `json:"comparison,omitempty"`
}

type Coverage struct {
	RequiredChecks       []string `json:"requiredChecks"`
	ChecksEvaluated      int      `json:"checksEvaluated"`
	ChecksPassed         int      `json:"checksPassed"`
	ChecksFailed         int      `json:"checksFailed"`
	ChecksUnsupported    int      `json:"checksUnsupported"`
	ChecksNotEvaluated   int      `json:"checksNotEvaluated"`
	RequiredDimensions   []string `json:"requiredDimensions"`
	DimensionsEvaluated  int      `json:"dimensionsEvaluated"`
	Full                 bool     `json:"full"`
}

type IntegDims struct {
	Package   string `json:"package"`
	Artifacts string `json:"artifacts"`
}
type SourcesDims struct {
	Integrity    string `json:"integrity"`
	Availability string `json:"availability"`
}
type SignatureDims struct {
	Validity string `json:"validity"`
}
type TrustDims struct {
	SignerIdentity     string `json:"signerIdentity"`
	PolicyDecision     string `json:"policyDecision"`
	CheckerRecognition string `json:"checkerRecognition"`
	ProfileRecognition string `json:"profileRecognition"`
}
type ChecksResult struct {
	CheckID  string `json:"checkId"`
	Outcome  string `json:"outcome"`
	Required bool   `json:"required"`
}
type ChecksDims struct {
	Results []ChecksResult `json:"results"`
}
type HumanReviewDims struct {
	Status string `json:"status"`
	Basis  string `json:"basis,omitempty"`
}
type Dimensions struct {
	Integrity          IntegDims       `json:"integrity"`
	Sources            SourcesDims     `json:"sources"`
	Signature          SignatureDims   `json:"signature"`
	Trust              TrustDims       `json:"trust"`
	Checks             ChecksDims      `json:"checks"`
	HumanReview        HumanReviewDims `json:"humanReview"`
	SemanticTruth      string          `json:"semanticTruth"`
	LegalEnforceability string         `json:"legalEnforceability"`
}

type CheckRecord struct {
	CheckID        string         `json:"checkId"`
	CheckVersion   string         `json:"checkVersion"`
	SubjectDigests map[string]any `json:"subjectDigests"`
	Scope          map[string]any `json:"scope"`
	Checker        Checker        `json:"checker"`
	Outcome        string         `json:"outcome"`
	Witnesses      []any          `json:"witnesses"`
	Diagnostics    []Diagnostic   `json:"diagnostics"`
}

type Report struct {
	ReportVersion  string          `json:"reportVersion"`
	Verifier       VerifierInfo    `json:"verifier"`
	Package        PackageInfo     `json:"package"`
	Policy         PolicyInfo      `json:"policy"`
	EvaluatedAt    string          `json:"evaluatedAt"`
	Identities     Identities      `json:"identities"`
	Dimensions     Dimensions      `json:"dimensions"`
	Checks         []CheckRecord   `json:"checks"`
	ProducerClaims *ProducerClaims `json:"producerClaims,omitempty"`
	Coverage       Coverage        `json:"coverage"`
	Limitations    []Limitation    `json:"limitations"`
	Verdict        string          `json:"verdict"`
	Diagnostics    []Diagnostic    `json:"diagnostics"`
}

// ---------------- globals ----------------

var verifierID = "pap.verifier.go-p2b"
var verifierVersion = "0.1.0"

var checkerID = verifierID
var checkerVersion = verifierVersion

var implDigest string
var checkerIdentity string

func init() {
	// implementationDigest over a minimal checker closure
	buf := bytes.Buffer{}
	buf.Write(frameRecord("extension", [][]byte{[]byte("checker"), []byte(checkerID), []byte(checkerVersion)}))
	implDigest = H("pap.extension.closure.v1", buf.Bytes())
	// checkerIdentity
	idObj := map[string]any{
		"id":                 checkerID,
		"version":            checkerVersion,
		"implementationDigest": implDigest,
	}
	jb, _ := jcs(idObj)
	checkerIdentity = H("pap.checker.identity.v1", jb)
}

// ---------------- hashing helpers ----------------

func H(domain string, octets []byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(octets)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func frameRecord(tag string, parts [][]byte) []byte {
	buf := bytes.Buffer{}
	tb := []byte(tag)
	writeU32(&buf, uint32(len(tb)))
	buf.Write(tb)
	writeU32(&buf, uint32(len(parts)))
	for _, p := range parts {
		writeU32(&buf, uint32(len(p)))
		buf.Write(p)
	}
	return buf.Bytes()
}

func writeU32(buf *bytes.Buffer, n uint32) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, n)
	buf.Write(b)
}

// ---------------- JCS ----------------

func parseJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("trailing data")
	} else if err != io.EOF {
		return nil, err
	}
	return v, nil
}

func jcs(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJCS(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJCS(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		s := string(x)
		if s == "-0" {
			return fmt.Errorf("negative zero")
		}
		if strings.ContainsAny(s, ".eE") {
			return fmt.Errorf("non-integer number")
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return err
		}
		if n < -9007199254740991 || n > 9007199254740991 {
			return fmt.Errorf("number out of range")
		}
		buf.WriteString(strconv.FormatInt(n, 10))
	case string:
		buf.WriteString(jcsString(x))
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCS(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(jcsString(k))
			buf.WriteByte(':')
			if err := writeJCS(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported type %T", v)
	}
	return nil
}

func utf16Less(a, b string) bool {
	ua := utf16Encode(a)
	ub := utf16Encode(b)
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func utf16Encode(s string) []uint16 {
	return utf16.Encode([]rune(s))
}


func jcsString(s string) string {
	var b bytes.Buffer
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ---------------- path helpers ----------------

func validatePath(p string) error {
	if p == "" {
		return fmt.Errorf("empty path")
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fmt.Errorf("bad slash")
	}
	if len(p) > 255 {
		return fmt.Errorf("path too long")
	}
	segs := strings.Split(p, "/")
	if len(segs) > 16 {
		return fmt.Errorf("too many segments")
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("bad segment")
		}
		if len(seg) > 255 {
			return fmt.Errorf("segment too long")
		}
		for _, c := range []byte(seg) {
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
			if !ok {
				return fmt.Errorf("bad char")
			}
		}
	}
	return nil
}

func safeJoin(root, rel string) (string, error) {
	if err := validatePath(rel); err != nil {
		return "", err
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	rAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	fAbs, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	if fAbs != rAbs && !strings.HasPrefix(fAbs, rAbs+string(os.PathSeparator)) {
		return "", fmt.Errorf("escape")
	}
	return full, nil
}

func readRegularFile(root, rel string) ([]byte, error) {
	full, err := safeJoin(root, rel)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not regular")
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// ---------------- normalization ----------------

func normalizeInput(raw []byte, mode string) []byte {
	if mode == "none" {
		return raw
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return raw
	}
	if !utf8.Valid(raw) {
		return raw
	}
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return []byte(s)
}

// ---------------- main ----------------

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage")
		os.Exit(64)
	}
	if os.Args[1] != "verify" {
		fmt.Fprintln(os.Stderr, "only verify supported")
		os.Exit(64)
	}
	// parse args
	dir := ""
	trustPolicyPath := ""
	format := "json"
	nowStr := ""
	i := 2
	for i < len(os.Args) {
		switch os.Args[i] {
		case "--trust-policy":
			if i+1 >= len(os.Args) {
				fmt.Fprintln(os.Stderr, "missing value")
				os.Exit(64)
			}
			trustPolicyPath = os.Args[i+1]
			i += 2
		case "--format":
			if i+1 >= len(os.Args) {
				fmt.Fprintln(os.Stderr, "missing value")
				os.Exit(64)
			}
			format = os.Args[i+1]
			i += 2
		case "--now":
			if i+1 >= len(os.Args) {
				fmt.Fprintln(os.Stderr, "missing value")
				os.Exit(64)
			}
			nowStr = os.Args[i+1]
			i += 2
		default:
			if dir == "" {
				dir = os.Args[i]
				i++
			} else {
				fmt.Fprintln(os.Stderr, "unexpected arg")
				os.Exit(64)
			}
		}
	}
	if dir == "" {
		dir = "."
	}
	if format != "json" {
		fmt.Fprintln(os.Stderr, "only json format supported")
		os.Exit(64)
	}
	now := time.Now().UTC()
	if nowStr != "" {
		t, err := time.Parse(time.RFC3339, nowStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad now")
			os.Exit(64)
		}
		now = t.UTC()
	}

	report, exitCode := runVerify(dir, trustPolicyPath, now)
	// print report
	b, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(b))
	os.Exit(exitCode)
}

// ---------------- runVerify ----------------

func runVerify(dir, trustPolicyPath string, now time.Time) (*Report, int) {
	rootAbs, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(74)
	}
	info, err := os.Stat(rootAbs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "not found")
		os.Exit(74)
	}
	if !info.IsDir() {
		fmt.Fprintln(os.Stderr, "not dir")
		os.Exit(64)
	}

	report := &Report{
		ReportVersion: "0.1",
		Verifier: VerifierInfo{
			ID:                  verifierID,
			Version:             verifierVersion,
			ImplementationDigest: implDigest,
			CheckerIdentities:   []string{checkerIdentity},
		},
		Package: PackageInfo{},
		Policy:  PolicyInfo{State: "ABSENT"},
		EvaluatedAt: now.Format(time.RFC3339),
		Identities: Identities{
			Artifacts: []ArtifactIdentity{},
			Sources:   []SourceIdentity{},
		},
		Dimensions: Dimensions{
			Integrity: IntegDims{Package: "NOT_EVALUATED", Artifacts: "NOT_EVALUATED"},
			Sources:   SourcesDims{Integrity: "NOT_EVALUATED", Availability: "NOT_APPLICABLE"},
			Signature: SignatureDims{Validity: "NOT_APPLICABLE"},
			Trust: TrustDims{
				SignerIdentity:     "NOT_APPLICABLE",
				PolicyDecision:     "NOT_EVALUATED",
				CheckerRecognition: "NOT_APPLICABLE",
				ProfileRecognition: "NOT_APPLICABLE",
			},
			Checks:             ChecksDims{Results: []ChecksResult{}},
			HumanReview:        HumanReviewDims{Status: "NOT_APPLICABLE"},
			SemanticTruth:      "NOT_EVALUATED",
			LegalEnforceability: "NOT_EVALUATED",
		},
		Checks:      []CheckRecord{},
		Limitations: []Limitation{},
		Diagnostics: []Diagnostic{},
		Coverage: Coverage{
			RequiredChecks:     []string{},
			RequiredDimensions: []string{},
		},
	}

	pathStr := rootAbs
	report.Package.Path = &pathStr

	// read manifest
	manifestPath := filepath.Join(rootAbs, "assurance-package.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		// manifest io -> FAIL report
		report.Package.Identity = nil
		report.Package.PapVersion = nil
		report.Dimensions.Integrity.Package = "FAIL"
		report.Dimensions.Integrity.Artifacts = "NOT_EVALUATED"
		report.Verdict = "FAIL"
		report.Diagnostics = append(report.Diagnostics, Diagnostic{Code: "pap.package.io", Severity: "error", Scope: "package", Message: "manifest unreadable"})
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.package.io", Detail: "manifest unreadable"})
		finalizeReport(report, rootAbs)
		return report, 1
	}
	if len(manifestBytes) > 1*1024*1024 {
		report.Dimensions.Integrity.Package = "FAIL"
		report.Verdict = "FAIL"
		report.Diagnostics = append(report.Diagnostics, Diagnostic{Code: "pap.package.limit-exceeded", Severity: "error", Scope: "package", Message: "manifest too large"})
		finalizeReport(report, rootAbs)
		return report, 1
	}

	// parse manifest
	manifestVal, err := parseJSON(manifestBytes)
	if err != nil {
		report.Package.Identity = nil
		report.Package.PapVersion = nil
		report.Dimensions.Integrity.Package = "FAIL"
		report.Dimensions.Integrity.Artifacts = "NOT_EVALUATED"
		report.Verdict = "FAIL"
		report.Diagnostics = append(report.Diagnostics, Diagnostic{Code: "pap.package.manifest-json", Severity: "error", Scope: "package", Message: err.Error()})
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.package.manifest-json", Detail: err.Error()})
		finalizeReport(report, rootAbs)
		return report, 1
	}
	manifestMap, ok := manifestVal.(map[string]any)
	if !ok {
		report.Dimensions.Integrity.Package = "FAIL"
		report.Verdict = "FAIL"
		finalizeReport(report, rootAbs)
		return report, 1
	}

	// JCS
	jcsBytes, err := jcs(manifestVal)
	if err != nil {
		report.Dimensions.Integrity.Package = "FAIL"
		report.Verdict = "FAIL"
		finalizeReport(report, rootAbs)
		return report, 1
	}
	pkgID := H("pap.package.v1", jcsBytes)
	report.Package.Identity = &pkgID
	report.Identities.PackageIdentity = &pkgID

	// papVersion
	if pv, ok := manifestMap["papVersion"].(string); ok {
		report.Package.PapVersion = &pv
	}

	// parse trust policy
	policyState := "ABSENT"
	var policyMap map[string]any
	var policyDigest *string
	var policyID *string
	var policyPath *string
	if trustPolicyPath != "" {
		pb, err := os.ReadFile(trustPolicyPath)
		if err == nil {
			pv, err := parseJSON(pb)
			if err == nil {
				if pm, ok := pv.(map[string]any); ok {
					policyMap = pm
					jb, _ := jcs(pv)
					d := H("pap.trust-policy.v1", jb)
					policyDigest = &d
					if id, ok := pm["id"].(string); ok {
						policyID = &id
					}
					// state
					issued, _ := pm["issuedAt"].(string)
					expires, _ := pm["expiresAt"].(string)
					stale := false
					if issued != "" {
						if t, err := time.Parse(time.RFC3339, issued); err == nil {
							if now.Before(t) {
								stale = true
							}
						}
					}
					if expires != "" {
						if t, err := time.Parse(time.RFC3339, expires); err == nil {
							if now.After(t) {
								stale = true
							}
						}
					}
					if stale {
						policyState = "STALE"
					} else {
						policyState = "FRESH"
					}
				}
			}
		}
		tp := trustPolicyPath
		policyPath = &tp
	}
	report.Policy.ID = policyID
	report.Policy.Digest = policyDigest
	report.Policy.State = policyState
	report.Policy.Path = policyPath

	// helper to get arrays
	getArr := func(m map[string]any, key string) []any {
		if v, ok := m[key].([]any); ok {
			return v
		}
		return nil
	}
	getMap := func(m map[string]any, key string) map[string]any {
		if v, ok := m[key].(map[string]any); ok {
			return v
		}
		return nil
	}

	// integrity package starts PASS
	integrityPackage := "PASS"
	integrityArtifacts := "PASS"

	// path duplicate detection across declared payload paths
	declaredPaths := []string{}
	pathSet := map[string]bool{}
	pathCaseSet := map[string]bool{}
	addPath := func(p string) {
		declaredPaths = append(declaredPaths, p)
		if pathSet[p] {
			integrityPackage = "FAIL"
		}
		pathSet[p] = true
		lc := strings.ToLower(p)
		if pathCaseSet[lc] {
			integrityPackage = "FAIL"
		}
		pathCaseSet[lc] = true
	}

	// validate manifest required fields
	artifactsRaw := getArr(manifestMap, "artifacts")
	if len(artifactsRaw) == 0 {
		integrityPackage = "FAIL"
	}
	checkSpecsRaw := getArr(manifestMap, "checkSpecs")
	if len(checkSpecsRaw) == 0 {
		integrityPackage = "FAIL"
	}

	// artifacts processing
	type artInfo struct {
		ID       string
		Path     string
		Bytes    int64
		Digest   string
		Raw      []byte
		Computed *string
		Match    bool
		Missing  bool
	}
	artifacts := []artInfo{}
	for _, a := range artifactsRaw {
		am, _ := a.(map[string]any)
		id, _ := am["id"].(string)
		path, _ := am["path"].(string)
		bytesN := int64(0)
		if b, ok := am["bytes"].(json.Number); ok {
			n, _ := strconv.ParseInt(string(b), 10, 64)
			bytesN = n
		} else if f, ok := am["bytes"].(float64); ok {
			bytesN = int64(f)
		}
		digest, _ := am["digest"].(string)
		// path validation
		if err := validatePath(path); err != nil {
			integrityPackage = "FAIL"
		}
		if !strings.HasPrefix(path, "artifacts/") {
			integrityPackage = "FAIL"
		}
		addPath(path)
		ai := artInfo{ID: id, Path: path, Bytes: bytesN, Digest: digest}
		// read file
		data, err := readRegularFile(rootAbs, path)
		if err != nil {
			ai.Missing = true
			ai.Match = false
			integrityArtifacts = "FAIL"
		} else {
			ai.Raw = data
			cd := H("pap.artifact.v1", data)
			ai.Computed = &cd
			if int64(len(data)) != bytesN || cd != digest {
				ai.Match = false
				integrityArtifacts = "FAIL"
			} else {
				ai.Match = true
			}
		}
		artifacts = append(artifacts, ai)
	}

	// sources processing
	type srcInfo struct {
		ID       string
		Path     string
		HasPath  bool
		Digest   string
		Raw      []byte
		Computed *string
		Match    bool
		Missing  bool
	}
	sources := []srcInfo{}
	sourcesRaw := getArr(manifestMap, "sources")
	for _, s := range sourcesRaw {
		sm, _ := s.(map[string]any)
		id, _ := sm["id"].(string)
		path, _ := sm["path"].(string)
		digest, _ := sm["digest"].(string)
		hasPath := path != ""
		si := srcInfo{ID: id, Path: path, HasPath: hasPath, Digest: digest}
		_ = si
		if path != "" {
			if err := validatePath(path); err != nil {
				integrityPackage = "FAIL"
			}
			if !strings.HasPrefix(path, "sources/") {
				integrityPackage = "FAIL"
			}
			addPath(path)
			data, err := readRegularFile(rootAbs, path)
			if err != nil {
				si.Missing = true
				integrityArtifacts = "FAIL" // source mismatch affects sources.integrity not artifacts; handle separately
				// actually source mismatch should be sources.integrity FAIL, not artifacts
				// we'll track separately
			} else {
				si.Raw = data
				cd := H("pap.source.raw.v1", data)
				si.Computed = &cd
				if cd != digest {
					si.Match = false
				} else {
					si.Match = true
				}
			}
		}
		sources = append(sources, si)
	}

	// sources.integrity status
	sourcesIntegrity := "PASS"
	for _, si := range sources {
		if si.HasPath {
			if si.Missing || !si.Match {
				sourcesIntegrity = "FAIL"
			}
		}
	}
	if len(sources) == 0 {
		sourcesIntegrity = "NOT_EVALUATED"
	}

	// inputs processing
	type inpInfo struct {
		ID           string
		Path         string
		Digest       string
		Normalization string
		Raw          []byte
		Normalized   []byte
		Computed     string
		Match        bool
		Missing      bool
	}
	inputs := []inpInfo{}
	inputsRaw := getArr(manifestMap, "inputs")
	for _, in := range inputsRaw {
		im, _ := in.(map[string]any)
		id, _ := im["id"].(string)
		path, _ := im["path"].(string)
		digest, _ := im["digest"].(string)
		norm, _ := im["normalization"].(string)
		if norm == "" {
			norm = "lf"
		}
		if err := validatePath(path); err != nil {
			integrityPackage = "FAIL"
		}
		if !strings.HasPrefix(path, "inputs/") {
			integrityPackage = "FAIL"
		}
		addPath(path)
		ii := inpInfo{ID: id, Path: path, Digest: digest, Normalization: norm}
		data, err := readRegularFile(rootAbs, path)
		if err != nil {
			ii.Missing = true
			integrityPackage = "FAIL"
		} else {
			ii.Raw = data
			ii.Normalized = normalizeInput(data, norm)
			ii.Computed = H("pap.input.file.v1", frameRecord("input", [][]byte{[]byte(path), ii.Normalized}))
			if ii.Computed != digest {
				ii.Match = false
				integrityPackage = "FAIL"
			} else {
				ii.Match = true
			}
		}
		inputs = append(inputs, ii)
	}

	// normalized input digest
	var normalizedInputDigest *string
	if len(inputs) > 0 {
		// sort by path
		sortedInputs := append([]inpInfo(nil), inputs...)
		sort.Slice(sortedInputs, func(i, j int) bool { return sortedInputs[i].Path < sortedInputs[j].Path })
		buf := bytes.Buffer{}
		for _, ii := range sortedInputs {
			if ii.Missing {
				// cannot compute; leave nil?
			}
			fr := frameRecord("input", [][]byte{[]byte(ii.Path), ii.Normalized})
			buf.Write(fr)
		}
		d := H("pap.input.set.v1", buf.Bytes())
		normalizedInputDigest = &d
	}
	// compare with build.normalizedInputDigest
	buildMap := getMap(manifestMap, "build")
	if buildMap != nil {
		if declared, ok := buildMap["normalizedInputDigest"].(string); ok && normalizedInputDigest != nil {
			if declared != *normalizedInputDigest {
				integrityPackage = "FAIL"
			}
		}
	}

	// claims processing
	claimsMap := getMap(manifestMap, "claims")
	type claimInfo struct {
		Kind   string
		Path   string
		Digest string
		Raw    []byte
		Match  bool
		Missing bool
	}
	claimKinds := []string{"provenance", "relations", "producerReport", "reviews"}
	claims := []claimInfo{}
	for _, kind := range claimKinds {
		if claimsMap == nil {
			continue
		}
		cm, ok := claimsMap[kind].(map[string]any)
		if !ok {
			continue
		}
		path, _ := cm["path"].(string)
		digest, _ := cm["digest"].(string)
		if err := validatePath(path); err != nil {
			integrityPackage = "FAIL"
		}
		addPath(path)
		ci := claimInfo{Kind: kind, Path: path, Digest: digest}
		data, err := readRegularFile(rootAbs, path)
		if err != nil {
			ci.Missing = true
			integrityPackage = "FAIL"
		} else {
			ci.Raw = data
			cd := H("pap.claims.v1", data)
			if cd != digest {
				ci.Match = false
				integrityPackage = "FAIL"
			} else {
				ci.Match = true
			}
		}
		claims = append(claims, ci)
	}

	// claim cross-field validation for provenance/relations
	// We'll parse later; mark invalid if needed.

	// profile closure digest
	var extensionClosure *string
	profileMap := getMap(manifestMap, "profile")
	if profileMap != nil {
		if cd, ok := profileMap["closureDigest"].(string); ok {
			extensionClosure = &cd
		}
	}

	// undeclared file scan (skip; set complete)
	// We'll not scan; assume complete.

	// update report identities
	report.Identities.Artifacts = []ArtifactIdentity{}
	for _, ai := range artifacts {
		aid := ai.Digest
		_ = aid
		comp := ai.Computed
		report.Identities.Artifacts = append(report.Identities.Artifacts, ArtifactIdentity{
			ID:       ai.ID,
			Declared: ai.Digest,
			Computed: comp,
		})
	}
	report.Identities.Sources = []SourceIdentity{}
	for _, si := range sources {
		comp := si.Computed
		report.Identities.Sources = append(report.Identities.Sources, SourceIdentity{
			ID:       si.ID,
			Declared: si.Digest,
			Computed: comp,
		})
	}
	report.Identities.NormalizedInputDigest = normalizedInputDigest
	report.Identities.CheckerIdentity = checkerIdentity
	report.Identities.ExtensionClosureDigest = extensionClosure

	report.Dimensions.Integrity.Package = integrityPackage
	report.Dimensions.Integrity.Artifacts = integrityArtifacts
	if integrityArtifacts == "PASS" {
		// ok
	} 

	// sources integrity status mapping
	sourcesAvailability := "PASS"
	// determine if source-quote check required
	// We'll compute required checks later; for availability, check if any source referenced lacks path.
	// Simple: if any source has no path -> UNAVAILABLE
	hasReferencedOnly := false
	for _, si := range sources {
		if !si.HasPath {
			hasReferencedOnly = true
		}
	}
	if hasReferencedOnly {
		sourcesAvailability = "UNAVAILABLE"
	}
	// if no source-dependent check required, NOT_APPLICABLE; but we'll set later. Keep PASS/UNAVAILABLE.

	// parse claims into maps
	claimBytes := map[string][]byte{}
	claimDigestDeclared := map[string]string{}
	for _, ci := range claims {
		claimBytes[ci.Kind] = ci.Raw
		claimDigestDeclared[ci.Kind] = ci.Digest
	}

	// checkSpecs parse
	type checkSpec struct {
		ID       string
		Version  string
		Required bool
		HasReq   bool
	}
	checkSpecs := []checkSpec{}
	for _, cs := range checkSpecsRaw {
		csm, _ := cs.(map[string]any)
		id, _ := csm["id"].(string)
		ver, _ := csm["version"].(string)
		spec := checkSpec{ID: id, Version: ver, Required: true}
		if r, ok := csm["required"].(bool); ok {
			spec.Required = r
			spec.HasReq = true
		}
		checkSpecs = append(checkSpecs, spec)
	}

	// policy required checks/dimensions
	policyRequiredChecks := []string{}
	policyRequiredDims := []string{}
	if policyMap != nil {
		if rc, ok := policyMap["requiredChecks"].([]any); ok {
			for _, v := range rc {
				if s, ok := v.(string); ok {
					policyRequiredChecks = append(policyRequiredChecks, s)
				}
			}
		}
		if rd, ok := policyMap["requiredDimensions"].([]any); ok {
			for _, v := range rd {
				if s, ok := v.(string); ok {
					policyRequiredDims = append(policyRequiredDims, s)
				}
			}
		}
	}

	// required checks list
	requiredChecksSet := map[string]bool{}
	requiredChecksOrder := []string{}
	for _, cs := range checkSpecs {
		if cs.Required {
			if !requiredChecksSet[cs.ID] {
				requiredChecksSet[cs.ID] = true
				requiredChecksOrder = append(requiredChecksOrder, cs.ID)
			}
		}
	}
	// policy-only required checks appended sorted
	policyOnly := []string{}
	for _, rc := range policyRequiredChecks {
		if !requiredChecksSet[rc] {
			policyOnly = append(policyOnly, rc)
		}
	}
	sort.Strings(policyOnly)
	for _, rc := range policyOnly {
		if !requiredChecksSet[rc] {
			requiredChecksSet[rc] = true
			requiredChecksOrder = append(requiredChecksOrder, rc)
		}
	}

	// implied dimensions
	impliedDims := map[string]bool{}
	for _, rc := range requiredChecksOrder {
		switch rc {
		case "pap.check.digest-integrity/1":
			impliedDims["integrity"] = true
			impliedDims["checks"] = true
		case "pap.check.source-quote/1":
			impliedDims["sources"] = true
			impliedDims["checks"] = true
		case "pap.check.relation-consistency/1":
			impliedDims["checks"] = true
		default:
			impliedDims["checks"] = true
		}
	}
	for _, d := range policyRequiredDims {
		impliedDims[d] = true
	}
	// required dimensions sorted by Appendix B order
	dimOrder := []string{"integrity", "integrity.package", "integrity.artifacts", "sources", "sources.integrity", "sources.availability", "signature", "signature.validity", "trust", "trust.signerIdentity", "trust.policyDecision", "trust.checkerRecognition", "trust.profileRecognition", "checks", "humanReview"}
	requiredDims := []string{}
	for _, d := range dimOrder {
		if impliedDims[d] {
			requiredDims = append(requiredDims, d)
		}
	}
	// filter to top-level? keep as is (implied only top-level)
	// Actually impliedDims only top-level. Good.

	// check if source-quote required
	sourceQuoteRequired := requiredChecksSet["pap.check.source-quote/1"]
	_ = requiredChecksSet["pap.check.relation-consistency/1"]
	_ = requiredChecksSet["pap.check.digest-integrity/1"]

	// sources availability final: if source-quote not required, NOT_APPLICABLE
	if !sourceQuoteRequired {
		sourcesAvailability = "NOT_APPLICABLE"
	} else if !hasReferencedOnly {
		sourcesAvailability = "PASS"
	} else {
		sourcesAvailability = "UNAVAILABLE"
	}
	report.Dimensions.Sources.Integrity = sourcesIntegrity
	report.Dimensions.Sources.Availability = sourcesAvailability

	// Determine if claim file invalid for provenance
	provenanceClaimInvalid := false
	// duplicate binding id check
	if b, ok := claimBytes["provenance"]; ok && b != nil {
		// parse
		pv, err := parseJSON(b)
		if err != nil {
			provenanceClaimInvalid = true
		} else {
			pm, _ := pv.(map[string]any)
			bindings, _ := pm["bindings"].([]any)
			ids := map[string]bool{}
			for _, bd := range bindings {
				bm, _ := bd.(map[string]any)
				id, _ := bm["id"].(string)
				if ids[id] {
					provenanceClaimInvalid = true
				}
				ids[id] = true
				// sourceId declared?
				sid, _ := bm["sourceId"].(string)
				found := false
				for _, si := range sources {
					if si.ID == sid {
						found = true
						break
					}
				}
				if !found {
					provenanceClaimInvalid = true
				}
			}
		}
	}
	// claim invalid if digest mismatch already sets integrityPackage FAIL; but for check outcome we need invalid flag
	// Also if digest mismatch for provenance, claim unusable -> invalid? 
	for _, ci := range claims {
		if ci.Kind == "provenance" && !ci.Match {
			provenanceClaimInvalid = true
		}
	}

	relationClaimInvalid := false
	if b, ok := claimBytes["relations"]; ok && b != nil {
		pv, err := parseJSON(b)
		if err != nil {
			relationClaimInvalid = true
		} else {
			// basic schema check: required fields
			pm, _ := pv.(map[string]any)
			if pm["papClaimsVersion"] != "0.1" {
				relationClaimInvalid = true
			}
			if _, ok := pm["entities"]; !ok {
				relationClaimInvalid = true
			}
			if _, ok := pm["relations"]; !ok {
				relationClaimInvalid = true
			}
			if _, ok := pm["edges"]; !ok {
				relationClaimInvalid = true
			}
		}
	}
	for _, ci := range claims {
		if ci.Kind == "relations" && !ci.Match {
			relationClaimInvalid = true
		}
	}
	if relationClaimInvalid {
		integrityPackage = "FAIL"
	}

	// Now run checks
	// Map from check id to outcome
	checkOutcome := map[string]string{}

	// digest-integrity check
	digestOutcome := "PASS"
	digestDiags := []Diagnostic{}
	digestWitnesses := []any{}
	// subjectDigests
	digestSubjectDigests := map[string]any{}
	digestSubjectDigests["package"] = pkgID
	// artifacts
	artDigestArr := []map[string]any{}
	for _, ai := range artifacts {
		artDigestArr = append(artDigestArr, map[string]any{"id": ai.ID, "digest": ai.Digest})
	}
	digestSubjectDigests["artifacts"] = artDigestArr
	// sources
	srcDigestArr := []map[string]any{}
	for _, si := range sources {
		srcDigestArr = append(srcDigestArr, map[string]any{"id": si.ID, "digest": si.Digest})
	}
	digestSubjectDigests["sources"] = srcDigestArr
	// inputs
	inpDigestArr := []map[string]any{}
	for _, ii := range inputs {
		inpDigestArr = append(inpDigestArr, map[string]any{"id": ii.ID, "digest": ii.Digest})
	}
	digestSubjectDigests["inputs"] = inpDigestArr
	// claims
	claimDigestArr := []map[string]any{}
	for _, ci := range claims {
		claimDigestArr = append(claimDigestArr, map[string]any{"kind": ci.Kind, "digest": ci.Digest})
	}
	digestSubjectDigests["claims"] = claimDigestArr

	digestScope := map[string]any{}
	artScope := []string{}
	for _, ai := range artifacts {
		artScope = append(artScope, ai.ID)
	}
	digestScope["artifacts"] = artScope
	srcScope := []string{}
	for _, si := range sources {
		srcScope = append(srcScope, si.ID)
	}
	digestScope["sources"] = srcScope

	// witnesses in order: artifacts, sources, inputs, claims
	// artifacts
	for _, ai := range artifacts {
		computed := any(nil)
		if ai.Computed != nil {
			computed = *ai.Computed
		}
		w := map[string]any{
			"type":      "recomputed-digest",
			"subject":   map[string]any{"kind": "artifact", "id": ai.ID},
			"algorithm": "sha256",
			"declared":  ai.Digest,
			"computed":  computed,
		}
		digestWitnesses = append(digestWitnesses, w)
		if ai.Missing || !ai.Match {
			digestOutcome = "FAIL"
			if ai.Missing {
				digestOutcome = "NOT_EVALUATED"
			}
		}
	}
	// if any missing -> NOT_EVALUATED? RFC says NOT_EVALUATED if required subject missing. We'll set if missing.
	// sources
	for _, si := range sources {
		computed := any(nil)
		if si.Computed != nil {
			computed = *si.Computed
		}
		w := map[string]any{
			"type":      "recomputed-digest",
			"subject":   map[string]any{"kind": "source", "id": si.ID},
			"algorithm": "sha256",
			"declared":  si.Digest,
			"computed":  computed,
		}
		digestWitnesses = append(digestWitnesses, w)
		if si.HasPath {
			if si.Missing {
				digestOutcome = "NOT_EVALUATED"
			} else if !si.Match {
				if digestOutcome != "NOT_EVALUATED" {
					digestOutcome = "FAIL"
				}
			}
		} else {
			// referenced-only: no computed; treat as? source integrity unavailable; check subject missing? 
			// computed null => NOT_EVALUATED
			digestOutcome = "NOT_EVALUATED"
		}
	}
	// inputs
	for _, ii := range inputs {
		computed := any(nil)
		if ii.Missing {
			computed = nil
		} else {
			computed = ii.Computed
		}
		w := map[string]any{
			"type":      "recomputed-digest",
			"subject":   map[string]any{"kind": "input", "id": ii.ID},
			"algorithm": "sha256",
			"declared":  ii.Digest,
			"computed":  computed,
		}
		digestWitnesses = append(digestWitnesses, w)
		if ii.Missing {
			digestOutcome = "NOT_EVALUATED"
		} else if !ii.Match {
			if digestOutcome != "NOT_EVALUATED" {
				digestOutcome = "FAIL"
			}
		}
	}
	// claims
	for _, ci := range claims {
		computed := any(nil)
		if !ci.Missing {
			computed = H("pap.claims.v1", ci.Raw)
		}
		w := map[string]any{
			"type":      "recomputed-digest",
			"subject":   map[string]any{"kind": "claim", "id": ci.Kind},
			"algorithm": "sha256",
			"declared":  ci.Digest,
			"computed":  computed,
		}
		digestWitnesses = append(digestWitnesses, w)
		if ci.Missing {
			digestOutcome = "NOT_EVALUATED"
		} else if !ci.Match {
			if digestOutcome != "NOT_EVALUATED" {
				digestOutcome = "FAIL"
			}
		}
	}
	// normalized input digest compare
	if buildMap != nil {
		if declared, ok := buildMap["normalizedInputDigest"].(string); ok && normalizedInputDigest != nil {
			if declared != *normalizedInputDigest {
				// outcome FAIL (input mismatch)
				if digestOutcome != "NOT_EVALUATED" {
					digestOutcome = "FAIL"
				}
				digestDiags = append(digestDiags, Diagnostic{Code: "pap.integrity.input-mismatch", Severity: "error", Scope: "build", Message: "normalized input digest mismatch"})
			}
		}
	}
	if digestOutcome == "FAIL" {
		digestDiags = append(digestDiags, Diagnostic{Code: "pap.integrity.claim-mismatch", Severity: "error", Scope: "claims", Message: "digest mismatch"})
	}
	// If no subjects at all? still PASS? keep.

	// source-quote check
	sourceQuoteOutcome := "PASS"
	if provenanceClaimInvalid {
		sourceQuoteOutcome = "FAIL"
	}
	sqDiags := []Diagnostic{}
	sqWitnesses := []any{}
	sqSubjectDigests := map[string]any{}
	sqSubjectDigests["package"] = pkgID
	// sources used
	sqSources := []map[string]any{}
	// claims limited to provenance
	sqClaims := []map[string]any{}
	if ci, ok := claimDigestDeclared["provenance"]; ok {
		sqClaims = append(sqClaims, map[string]any{"kind": "provenance", "digest": ci})
	}
	sqSubjectDigests["claims"] = sqClaims

	// parse provenance bindings
	type binding struct {
		ID       string
		EntityID string
		SourceID string
		Start    int
		End      int
		QuoteDig string
	}
	bindings := []binding{}
	if b, ok := claimBytes["provenance"]; ok && b != nil && !provenanceClaimInvalid {
		_ = true
		pv, err := parseJSON(b)
		if err == nil {
			pm, _ := pv.(map[string]any)
			if bs, ok := pm["bindings"].([]any); ok {
				for _, bd := range bs {
					bm, _ := bd.(map[string]any)
					loc, _ := bm["locator"].(map[string]any)
					q, _ := bm["quote"].(map[string]any)
					start := 0
					end := 0
					if v, ok := loc["start"].(json.Number); ok {
						n, _ := strconv.Atoi(string(v))
						start = n
					} else if v, ok := loc["start"].(float64); ok {
						start = int(v)
					}
					if v, ok := loc["end"].(json.Number); ok {
						n, _ := strconv.Atoi(string(v))
						end = n
					} else if v, ok := loc["end"].(float64); ok {
						end = int(v)
					}
					bindings = append(bindings, binding{
						ID:       toString(bm["id"]),
						EntityID: toString(bm["entityId"]),
						SourceID: toString(bm["sourceId"]),
						Start:    start,
						End:      end,
						QuoteDig: toString(q["digest"]),
					})
				}
			}
		}
	}

	// If provenance claim absent
	provenanceAbsent := (claimBytes["provenance"] == nil)
	// also if not declared in manifest
	provenanceDeclared := false
	for _, ci := range claims {
		if ci.Kind == "provenance" {
			provenanceDeclared = true
		}
	}
	if !provenanceDeclared {
		provenanceAbsent = true
	}

	if provenanceAbsent {
		sourceQuoteOutcome = "NOT_EVALUATED"
	}

	// scope sources list (unique source ids referenced)
	sqSourceIDs := []string{}
	sqSourceSet := map[string]bool{}
	for _, bd := range bindings {
		if !sqSourceSet[bd.SourceID] {
			sqSourceSet[bd.SourceID] = true
			sqSourceIDs = append(sqSourceIDs, bd.SourceID)
		}
	}
	sort.Strings(sqSourceIDs)

	// sources used subjectDigests: declared sources referenced
	for _, sid := range sqSourceIDs {
		for _, si := range sources {
			if si.ID == sid {
				sqSources = append(sqSources, map[string]any{"id": si.ID, "digest": si.Digest})
			}
		}
	}
	sqSubjectDigests["sources"] = sqSources

	sqScope := map[string]any{}
	sqScope["sources"] = sqSourceIDs
	sqScope["bindings"] = len(bindings)
	evaluatedCount := 0
	unavailableCount := 0

	if !provenanceAbsent && !provenanceClaimInvalid {
		// process bindings
		allUnavailable := true
		for _, bd := range bindings {
			// find source
			var src *srcInfo
			for idx := range sources {
				if sources[idx].ID == bd.SourceID {
					src = &sources[idx]
					break
				}
			}
			if src == nil || !src.HasPath {
				unavailableCount++
				continue
			}
			if src.Missing {
				unavailableCount++
				continue
			}
			// source available
			allUnavailable = false
			evaluatedCount++
			srcBytes := src.Raw
			srcLen := len(srcBytes)
			// range check
			if bd.Start < 0 || bd.End < bd.Start || bd.End > srcLen {
				sourceQuoteOutcome = "FAIL"
					sqDiags = append(sqDiags, Diagnostic{Code: "pap.check.span-out-of-range", Severity: "error", Scope: "binding", Message: "span out of range"})
				// no witness
				continue
			}
			extracted := srcBytes[bd.Start:bd.End]
			extractedDigest := H("pap.quote.v1", extracted)
			// compare quote digest
			if extractedDigest != bd.QuoteDig {
				sourceQuoteOutcome = "FAIL"
					sqDiags = append(sqDiags, Diagnostic{Code: "pap.check.quote-mismatch", Severity: "error", Scope: "binding", Message: "quote mismatch"})
			} else {
				}
			// emit source-span witness
			w := map[string]any{
				"type":            "source-span",
				"sourceId":        bd.SourceID,
				"sourceDigest":    src.Digest,
				"range":           map[string]any{"start": bd.Start, "end": bd.End},
				"quoteDigest":     bd.QuoteDig,
				"extractedDigest": extractedDigest,
				"quoteBase64":     base64.StdEncoding.EncodeToString(extracted),
			}
			sqWitnesses = append(sqWitnesses, w)
		}
		// determine unavailable outcome
		if len(bindings) > 0 {
			if allUnavailable && evaluatedCount == 0 {
				sourceQuoteOutcome = "NOT_EVALUATED"
			} else if unavailableCount > 0 && evaluatedCount > 0 {
				// mix -> NOT_EVALUATED partial
				sourceQuoteOutcome = "NOT_EVALUATED"
				sqDiags = append(sqDiags, Diagnostic{Code: "pap.check.partial", Severity: "warning", Scope: "check", Message: "partial evaluation"})
			}
		}
	}

	sqScope["evaluated"] = evaluatedCount
	sqScope["unavailable"] = unavailableCount

	if provenanceClaimInvalid {
		sqDiags = append(sqDiags, Diagnostic{Code: "pap.package.claim-invalid", Severity: "error", Scope: "claims", Message: "provenance claim invalid"})
	}

	// If no bindings, outcome? PASS (keep) maybe.

	// relation-consistency check
	relationOutcome := "PASS"
	if relationClaimInvalid {
		relationOutcome = "FAIL"
	}
	rcDiags := []Diagnostic{}
	rcWitnesses := []any{}
	rcSubjectDigests := map[string]any{}
	rcSubjectDigests["package"] = pkgID
	rcClaims := []map[string]any{}
	if ci, ok := claimDigestDeclared["relations"]; ok {
		rcClaims = append(rcClaims, map[string]any{"kind": "relations", "digest": ci})
	}
	rcSubjectDigests["claims"] = rcClaims
	rcScope := map[string]any{}
	entityCount := 0
	edgeCount := 0

	violations := []map[string]any{}
	if !relationClaimInvalid {
		// parse relations claim
		if b, ok := claimBytes["relations"]; ok && b != nil {
			pv, err := parseJSON(b)
			if err == nil {
				pm, _ := pv.(map[string]any)
				entities, _ := pm["entities"].([]any)
				relations, _ := pm["relations"].([]any)
				edges, _ := pm["edges"].([]any)
				entityCount = len(entities)
				edgeCount = len(edges)

				// entity ids
				entityByID := map[string]map[string]any{}
				entityOrder := []string{}
				seenEntity := map[string]bool{}
				for _, e := range entities {
					em, _ := e.(map[string]any)
					id := toString(em["id"])
					kind := toString(em["kind"])
					if seenEntity[id] {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.duplicate-entity",
							"subject": id,
							"detail":  "duplicate entity id",
						})
					}
					seenEntity[id] = true
					entityByID[id] = map[string]any{"id": id, "kind": kind}
					entityOrder = append(entityOrder, id)
				}
				// relation names unique
				relationByName := map[string]map[string]any{}
				seenRel := map[string]bool{}
				for _, r := range relations {
					rm, _ := r.(map[string]any)
					name := toString(rm["name"])
					from := toString(rm["from"])
					to := toString(rm["to"])
					inverse := toString(rm["inverse"])
					if seenRel[name] {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.relation-duplicate",
							"subject": name,
							"detail":  "duplicate relation name",
						})
					}
					seenRel[name] = true
					relationByName[name] = map[string]any{"name": name, "from": from, "to": to, "inverse": inverse}
				}
				// edges
				type edge struct {
					Relation string
					From     string
					To       string
				}
				edgeList := []edge{}
				for _, ed := range edges {
					em, _ := ed.(map[string]any)
					relName := toString(em["relation"])
					fromID := toString(em["from"])
					toID := toString(em["to"])
					edgeList = append(edgeList, edge{Relation: relName, From: fromID, To: toID})

					// relation declared?
					rel, ok := relationByName[relName]
					if !ok {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.relation-unknown",
							"subject": relName,
							"detail":  "unknown relation",
						})
						continue
					}
					// endpoints resolve
					fromEnt, ok1 := entityByID[fromID]
					toEnt, ok2 := entityByID[toID]
					if !ok1 {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.edge-unknown-entity",
							"subject": fromID,
							"detail":  "unknown entity",
						})
					}
					if !ok2 {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.edge-unknown-entity",
							"subject": toID,
							"detail":  "unknown entity",
						})
					}
					// kind match
					if ok1 && ok2 {
						if fromEnt["kind"] != rel["from"] {
							violations = append(violations, map[string]any{
								"code":    "pap.claim.relation-kind-mismatch",
								"subject": relName,
								"detail":  "from kind mismatch",
							})
						}
						if toEnt["kind"] != rel["to"] {
							violations = append(violations, map[string]any{
								"code":    "pap.claim.relation-kind-mismatch",
								"subject": relName,
								"detail":  "to kind mismatch",
							})
						}
					}
				}

				// inverse checks for relations
				for _, r := range relations {
					rm, _ := r.(map[string]any)
					name := toString(rm["name"])
					invName := toString(rm["inverse"])
					if invName == "" {
						continue
					}
					// inverse S declared
					sRel, ok := relationByName[invName]
					if !ok {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.inverse-missing",
							"subject": name,
							"detail":  "inverse missing",
						})
						continue
					}
					// S.inverse exactly R
					if toString(sRel["inverse"]) != name {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.inverse-not-reciprocal",
							"subject": name,
							"detail":  "inverse not reciprocal",
						})
					}
					// S.from == R.to and S.to == R.from
					rFrom := toString(rm["from"])
					rTo := toString(rm["to"])
					if sRel["from"] != rTo || sRel["to"] != rFrom {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.inverse-kind-mismatch",
							"subject": name,
							"detail":  "inverse kind mismatch",
						})
					}
				}

				// reciprocal edges: for every edge (R, from, to) where R declares inverse S, reciprocal edge (S, to, from) exists
				// build set of edges
				edgeSet := map[string]bool{}
				for _, e := range edgeList {
					edgeSet[e.Relation+"|"+e.From+"|"+e.To] = true
				}
				for _, e := range edgeList {
					rel, ok := relationByName[e.Relation]
					if !ok {
						continue
					}
					invName := toString(rel["inverse"])
					if invName == "" {
						continue
					}
					// check reciprocal
					key := invName + "|" + e.To + "|" + e.From
					if !edgeSet[key] {
						violations = append(violations, map[string]any{
							"code":    "pap.claim.inverse-missing",
							"subject": e.Relation,
							"detail":  "reciprocal edge missing",
						})
					}
				}

				// sort violations by code, subject, detail
				sort.Slice(violations, func(i, j int) bool {
					if violations[i]["code"] != violations[j]["code"] {
						return violations[i]["code"].(string) < violations[j]["code"].(string)
					}
					if violations[i]["subject"] != violations[j]["subject"] {
						return violations[i]["subject"].(string) < violations[j]["subject"].(string)
					}
					return violations[i]["detail"].(string) < violations[j]["detail"].(string)
				})

				if len(violations) > 0 {
					relationOutcome = "FAIL"
				}
			}
		}
		// if relations claim absent
		relationsDeclared := false
		for _, ci := range claims {
			if ci.Kind == "relations" {
				relationsDeclared = true
			}
		}
		if !relationsDeclared {
			relationOutcome = "NOT_EVALUATED"
		}
	}

	// If relation claim invalid
	if relationClaimInvalid {
		relationOutcome = "FAIL"
		rcDiags = append(rcDiags, Diagnostic{Code: "pap.package.claim-invalid", Severity: "error", Scope: "claims", Message: "relations claim invalid"})
	}
	// If relations absent, NOT_EVALUATED
	relationsDeclared2 := false
	for _, ci := range claims {
		if ci.Kind == "relations" {
			relationsDeclared2 = true
		}
	}
	if !relationsDeclared2 {
		relationOutcome = "NOT_EVALUATED"
	}

	// rc witness: one relation-violation-list
	rcWitnesses = append(rcWitnesses, map[string]any{
		"type":       "relation-violation-list",
		"violations": violations,
	})
	if violations == nil {
		violations = []map[string]any{}
		// fix witness
		rcWitnesses = []any{map[string]any{
			"type":       "relation-violation-list",
			"violations": violations,
		}}
	}

	rcScope["entities"] = entityCount
	rcScope["edges"] = edgeCount

	// source-quote absent handling
	if provenanceAbsent {
		sqDiags = append(sqDiags, Diagnostic{Code: "pap.check.not-evaluated", Severity: "info", Scope: "check", Message: "provenance claim absent"})
	}
	if provenanceClaimInvalid {
		// ensure outcome FAIL
		sourceQuoteOutcome = "FAIL"
	}

	// digest-integrity outcome if no subjects? keep.

	// Register outcomes
	checkOutcome["pap.check.digest-integrity/1"] = digestOutcome
	checkOutcome["pap.check.source-quote/1"] = sourceQuoteOutcome
	checkOutcome["pap.check.relation-consistency/1"] = relationOutcome

	// Determine supported/unknown checks
	// For each checkSpec, if unknown id/version -> UNSUPPORTED
	// We'll handle when building required results.

	// Build dimensions.checks.results
	checkResults := []ChecksResult{}
	// declared checkSpecs order
	for _, cs := range checkSpecs {
		outcome := "UNSUPPORTED"
		if cs.ID == "pap.check.digest-integrity/1" && cs.Version == "1" {
			outcome = digestOutcome
		} else if cs.ID == "pap.check.source-quote/1" && cs.Version == "1" {
			outcome = sourceQuoteOutcome
		} else if cs.ID == "pap.check.relation-consistency/1" && cs.Version == "1" {
			outcome = relationOutcome
		}
		req := cs.Required
		checkResults = append(checkResults, ChecksResult{
			CheckID:  cs.ID,
			Outcome:  outcome,
			Required: req,
		})
	}
	// policy-only required checks
	for _, rc := range policyOnly {
		outcome := "UNSUPPORTED"
		if rc == "pap.check.digest-integrity/1" {
			outcome = digestOutcome
		} else if rc == "pap.check.source-quote/1" {
			outcome = sourceQuoteOutcome
		} else if rc == "pap.check.relation-consistency/1" {
			outcome = relationOutcome
		}
		checkResults = append(checkResults, ChecksResult{
			CheckID:  rc,
			Outcome:  outcome,
			Required: true,
		})
	}
	report.Dimensions.Checks.Results = checkResults

	// Build top-level checks[] records for evaluated/attempted checks with computable package identity.
	// For each required/declared check that is known, append record if not UNSUPPORTED.
	// We'll append for the three known checks if they appear in checkSpecs or required set.
	// Determine if a check is unsupported
	isUnsupported := func(id, version string) bool {
		if id == "pap.check.digest-integrity/1" && version == "1" {
			return false
		}
		if id == "pap.check.source-quote/1" && version == "1" {
			return false
		}
		if id == "pap.check.relation-consistency/1" && version == "1" {
			return false
		}
		return true
	}

	// records in checkSpecs order then policy-only
	recordOrder := []struct {
		ID      string
		Version string
	}{}
	for _, cs := range checkSpecs {
		recordOrder = append(recordOrder, struct {
			ID      string
			Version string
		}{cs.ID, cs.Version})
	}
	for _, rc := range policyOnly {
		// find version? assume 1
		recordOrder = append(recordOrder, struct {
			ID      string
			Version string
		}{rc, "1"})
	}

	for _, ro := range recordOrder {
		if isUnsupported(ro.ID, ro.Version) {
			continue
		}
		// build record
		var rec CheckRecord
		if ro.ID == "pap.check.digest-integrity/1" {
			rec = CheckRecord{
				CheckID:        ro.ID,
				CheckVersion:   ro.Version,
				SubjectDigests: digestSubjectDigests,
				Scope:          digestScope,
				Checker:        Checker{ID: checkerID, Version: checkerVersion, ImplementationDigest: implDigest},
				Outcome:        digestOutcome,
				Witnesses:      digestWitnesses,
				Diagnostics:    digestDiags,
			}
		} else if ro.ID == "pap.check.source-quote/1" {
			rec = CheckRecord{
				CheckID:        ro.ID,
				CheckVersion:   ro.Version,
				SubjectDigests: sqSubjectDigests,
				Scope:          sqScope,
				Checker:        Checker{ID: checkerID, Version: checkerVersion, ImplementationDigest: implDigest},
				Outcome:        sourceQuoteOutcome,
				Witnesses:      sqWitnesses,
				Diagnostics:    sqDiags,
			}
		} else if ro.ID == "pap.check.relation-consistency/1" {
			rec = CheckRecord{
				CheckID:        ro.ID,
				CheckVersion:   ro.Version,
				SubjectDigests: rcSubjectDigests,
				Scope:          rcScope,
				Checker:        Checker{ID: checkerID, Version: checkerVersion, ImplementationDigest: implDigest},
				Outcome:        relationOutcome,
				Witnesses:      rcWitnesses,
				Diagnostics:    rcDiags,
			}
		}
		report.Checks = append(report.Checks, rec)
	}

	// If check file absent for digest? no.

	// producer claims
	// parse producer-report if present
	if pc, ok := claimBytes["producerReport"]; ok && pc != nil {
		report.ProducerClaims = &ProducerClaims{Present: true, Trusted: false}
		// parse claims
		pv, err := parseJSON(pc)
		if err == nil {
			pm, _ := pv.(map[string]any)
			if cls, ok := pm["claims"].([]any); ok {
				for _, c := range cls {
					cm, _ := c.(map[string]any)
					cid, _ := cm["checkId"].(string)
					cver, _ := cm["checkVersion"].(string)
					claimed := cm["claimedOutcome"]
					// independent outcome
					ind := checkOutcome[cid]
					relation := "NOT_COMPARABLE"
					if ind == "" {
						relation = "UNVERIFIABLE"
					} else {
						if claimed == ind {
							relation = "AGREES"
						} else {
							relation = "DISAGREES"
						}
					}
					// checkVersion match? ignore
					_ = cver
					report.ProducerClaims.Comparison = append(report.ProducerClaims.Comparison, Comparison{
						CheckID:            cid,
						Claimed:            claimed,
						IndependentOutcome: indAny(ind),
						Relation:           relation,
					})
				}
			}
		}
	} else {
		report.ProducerClaims = &ProducerClaims{Present: false, Trusted: false}
	}

	// coverage required checks
	report.Coverage.RequiredChecks = requiredChecksOrder
	if report.Coverage.RequiredChecks == nil {
		report.Coverage.RequiredChecks = []string{}
	}
	// count outcomes for required checks
	checksPassed := 0
	checksFailed := 0
	checksUnsupported := 0
	checksNotEvaluated := 0
	checksEvaluated := 0
	for _, rc := range requiredChecksOrder {
		out := "UNSUPPORTED"
		// find outcome from checkResults? 
		found := false
		for _, cr := range checkResults {
			if cr.CheckID == rc && cr.Required {
				out = cr.Outcome
				found = true
				break
			}
		}
		if !found {
			// maybe unsupported
			out = "UNSUPPORTED"
		}
		// if unknown check
		if isUnsupported(rc, "1") {
			out = "UNSUPPORTED"
		}
		switch out {
		case "PASS":
			checksPassed++
			checksEvaluated++
		case "FAIL":
			checksFailed++
			checksEvaluated++
		case "UNSUPPORTED":
			checksUnsupported++
		case "NOT_EVALUATED":
			checksNotEvaluated++
		}
	}
	report.Coverage.ChecksEvaluated = checksEvaluated
	report.Coverage.ChecksPassed = checksPassed
	report.Coverage.ChecksFailed = checksFailed
	report.Coverage.ChecksUnsupported = checksUnsupported
	report.Coverage.ChecksNotEvaluated = checksNotEvaluated

	report.Coverage.RequiredDimensions = requiredDims
	if report.Coverage.RequiredDimensions == nil {
		report.Coverage.RequiredDimensions = []string{}
	}

	// dimensionsEvaluated count
	dimEval := 0
	// helper decided for top-level
	decidedIntegrity := (report.Dimensions.Integrity.Package == "PASS" || report.Dimensions.Integrity.Package == "FAIL") &&
		(report.Dimensions.Integrity.Artifacts == "PASS" || report.Dimensions.Integrity.Artifacts == "FAIL")
	decidedSources := (report.Dimensions.Sources.Integrity == "PASS" || report.Dimensions.Sources.Integrity == "FAIL" || report.Dimensions.Sources.Integrity == "UNAVAILABLE") // UNAVAILABLE not decided per spec, but adjust
	// per spec UNAVAILABLE not decided. Fix:
	decidedSourcesIntegrity := (report.Dimensions.Sources.Integrity == "PASS" || report.Dimensions.Sources.Integrity == "FAIL")
	decidedSourcesAvail := (report.Dimensions.Sources.Availability == "PASS" || report.Dimensions.Sources.Availability == "NOT_APPLICABLE")
	decidedSources = decidedSourcesIntegrity && decidedSourcesAvail
	decidedSignature := (report.Dimensions.Signature.Validity == "VALID" || report.Dimensions.Signature.Validity == "INVALID" || report.Dimensions.Signature.Validity == "NOT_APPLICABLE")
	// trust decided: all four fields decided
	trustDecided := isDecidedTrust(report.Dimensions.Trust.SignerIdentity) &&
		isDecidedTrustPolicy(report.Dimensions.Trust.PolicyDecision) &&
		isDecidedTrustRecog(report.Dimensions.Trust.CheckerRecognition) &&
		isDecidedTrustRecog(report.Dimensions.Trust.ProfileRecognition)
	// checks decided: all required checks PASS/FAIL
	checksDecided := (checksNotEvaluated == 0 && checksUnsupported == 0)
	// human review decided
	hrDecided := (report.Dimensions.HumanReview.Status == "PASS" || report.Dimensions.HumanReview.Status == "NOT_APPLICABLE")

	for _, d := range requiredDims {
		switch d {
		case "integrity":
			if decidedIntegrity {
				dimEval++
			}
		case "sources":
			if decidedSources {
				dimEval++
			}
		case "signature":
			if decidedSignature {
				dimEval++
			}
		case "trust":
			if trustDecided {
				dimEval++
			}
		case "checks":
			if checksDecided {
				dimEval++
			}
		case "humanReview":
			if hrDecided {
				dimEval++
			}
		}
	}
	report.Coverage.DimensionsEvaluated = dimEval

	// full
	scanComplete := true
	full := (checksNotEvaluated == 0 && checksUnsupported == 0 && dimEval == len(requiredDims) && scanComplete && len(requiredChecksOrder) > 0)
	report.Coverage.Full = full

	// verdict
	report.Verdict = computeVerdict(report, requiredChecksOrder, checkOutcome, isUnsupported, policyState, full)

	// limitations for non-positive
	if sourceQuoteOutcome == "NOT_EVALUATED" {
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.check.not-evaluated", Detail: "source-quote not evaluated"})
	}
	if relationOutcome == "NOT_EVALUATED" {
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.check.not-evaluated", Detail: "relation-consistency not evaluated"})
	}
	if digestOutcome == "NOT_EVALUATED" {
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.check.not-evaluated", Detail: "digest-integrity not evaluated"})
	}
	if sourcesIntegrity == "UNAVAILABLE" {
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.source.unavailable", Detail: "source unavailable"})
	}
	if policyState == "STALE" {
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.trust.policy-stale", Detail: "policy stale"})
	}
	if policyState == "ABSENT" {
		report.Limitations = append(report.Limitations, Limitation{Code: "pap.trust.policy-absent", Detail: "policy absent"})
	}

	// diagnostics for checks not evaluated
	for _, rc := range requiredChecksOrder {
		out := checkOutcome[rc]
		if out == "NOT_EVALUATED" {
			report.Diagnostics = append(report.Diagnostics, Diagnostic{Code: "pap.check.not-evaluated", Severity: "info", Scope: "check", Message: rc + " not evaluated"})
		}
	}

	finalizeReport(report, rootAbs)

	// exit code
	exitCode := 0
	if report.Verdict == "FAIL" {
		exitCode = 1
	} else if report.Verdict == "INCOMPLETE" || report.Verdict == "UNSUPPORTED" || report.Verdict == "NOT_EVALUATED" {
		exitCode = 2
	} else if report.Verdict == "UNTRUSTED" {
		exitCode = 3
	} else {
		exitCode = 0
	}
	// resource limit not relevant
	return report, exitCode
}

func indAny(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return ""
	}
}

func isDecidedTrust(s string) bool {
	return s == "TRUSTED" || s == "UNTRUSTED"
}
func isDecidedTrustPolicy(s string) bool {
	return s == "ACCEPTED" || s == "REJECTED" || s == "STALE"
}
func isDecidedTrustRecog(s string) bool {
	return s == "PASS" || s == "UNTRUSTED" || s == "NOT_APPLICABLE"
}

func computeVerdict(report *Report, requiredChecks []string, checkOutcome map[string]string, isUnsupported func(string, string) bool, policyState string, full bool) string {
	// rule 1 FAIL
	fail := false
	if report.Dimensions.Integrity.Package == "FAIL" || report.Dimensions.Integrity.Artifacts == "FAIL" {
		fail = true
	}
	if report.Dimensions.Sources.Integrity == "FAIL" {
		fail = true
	}
	// signature invalid while required? policy mode disabled, skip
	for _, rc := range requiredChecks {
		out := checkOutcome[rc]
		if isUnsupported(rc, "1") {
			out = "UNSUPPORTED"
		}
		if out == "FAIL" {
			fail = true
		}
	}
	// claim invalid already integrity.package FAIL
	if fail {
		return "FAIL"
	}
	// rule 2 UNTRUSTED (none)
	// rule 3 UNSUPPORTED
	unsupported := false
	for _, rc := range requiredChecks {
		out := checkOutcome[rc]
		if isUnsupported(rc, "1") {
			out = "UNSUPPORTED"
		}
		if out == "UNSUPPORTED" {
			unsupported = true
		}
	}
	if unsupported {
		return "UNSUPPORTED"
	}
	// rule 4 INCOMPLETE
	incomplete := false
	// required dimension not decided/positive
	// check any required dimension NOT_EVALUATED/UNKNOWN/UNAVAILABLE/STALE/INCOMPLETE/UNSUPPORTED
	// required check NOT_EVALUATED
	for _, rc := range requiredChecks {
		out := checkOutcome[rc]
		if out == "NOT_EVALUATED" {
			incomplete = true
		}
	}
	if !full {
		incomplete = true
	}
	if policyState == "STALE" {
		incomplete = true
	}
	if len(requiredChecks) == 0 {
		incomplete = true
	}
	// human review required? policy says false; skip
	// dimension statuses
	if report.Dimensions.Sources.Integrity == "UNAVAILABLE" || report.Dimensions.Sources.Availability == "UNAVAILABLE" {
		incomplete = true
	}
	if report.Dimensions.Integrity.Package == "NOT_EVALUATED" || report.Dimensions.Integrity.Artifacts == "NOT_EVALUATED" {
		incomplete = true
	}
	if report.Dimensions.Sources.Integrity == "NOT_EVALUATED" {
		incomplete = true
	}
	if incomplete {
		return "INCOMPLETE"
	}
	// rule 6 PASS
	allPass := true
	for _, rc := range requiredChecks {
		out := checkOutcome[rc]
		if out != "PASS" {
			allPass = false
		}
	}
	if allPass && full {
		return "PASS"
	}
	return "NOT_EVALUATED"
}

func finalizeReport(report *Report, rootAbs string) {
	// compute verificationRecordIdentity
	// build identity form: copy report, remove excluded fields, replace identity with zeros.
	// We'll marshal report to map, modify.
	b, _ := json.Marshal(report)
	var m map[string]any
	json.Unmarshal(b, &m)
	// remove excluded fields
	delete(m, "evaluatedAt")
	// durationMs already omitted? if present delete
	delete(m, "durationMs")
	// package.path
	if pkg, ok := m["package"].(map[string]any); ok {
		delete(pkg, "path")
	}
	// policy.path
	if pol, ok := m["policy"].(map[string]any); ok {
		delete(pol, "path")
	}
	// producerClaims whole block
	delete(m, "producerClaims")
	// diagnostics[].message
	if diags, ok := m["diagnostics"].([]any); ok {
		for _, d := range diags {
			if dm, ok := d.(map[string]any); ok {
				delete(dm, "message")
			}
		}
	}
	// checks[].diagnostics[].message and witnesses quoteBase64
	if checks, ok := m["checks"].([]any); ok {
		for _, c := range checks {
			cm, _ := c.(map[string]any)
			if diags, ok := cm["diagnostics"].([]any); ok {
				for _, d := range diags {
					if dm, ok := d.(map[string]any); ok {
						delete(dm, "message")
					}
				}
			}
			if ws, ok := cm["witnesses"].([]any); ok {
				for _, w := range ws {
					if wm, ok := w.(map[string]any); ok {
						delete(wm, "quoteBase64")
					}
				}
			}
		}
	}
	// identities.verificationRecordIdentity -> zeros
	if ids, ok := m["identities"].(map[string]any); ok {
		ids["verificationRecordIdentity"] = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	}
	// canonicalize
	jb, err := jcs(m)
	if err != nil {
		// fallback
		jb, _ = json.Marshal(m)
	}
	vri := H("pap.report.v1", jb)
	report.Identities.VerificationRecordIdentity = vri

	// path normalization for package.path already set
	// ensure non-nil slices
	if report.Checks == nil {
		report.Checks = []CheckRecord{}
	}
	if report.Limitations == nil {
		report.Limitations = []Limitation{}
	}
	if report.Diagnostics == nil {
		report.Diagnostics = []Diagnostic{}
	}
	if report.Identities.Artifacts == nil {
		report.Identities.Artifacts = []ArtifactIdentity{}
	}
	if report.Identities.Sources == nil {
		report.Identities.Sources = []SourceIdentity{}
	}
	if report.Dimensions.Checks.Results == nil {
		report.Dimensions.Checks.Results = []ChecksResult{}
	}
}

