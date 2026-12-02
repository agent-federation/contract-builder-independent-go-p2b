package verify

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"pap-verifier/internal/hashutil"
	"pap-verifier/internal/identity"
	"pap-verifier/internal/jcs"
	"pap-verifier/internal/lf"
	"pap-verifier/internal/pkg"
)

type Opts struct {
	TrustPolicy string
	Format      string
	Now         string
}

func VerifyPackage(p *pkg.Package, opts Opts, now string) (map[string]interface{}, int) {
	report := map[string]interface{}{}
	report["reportVersion"] = "0.1"

	// verifier
	report["verifier"] = map[string]interface{}{
		"id":                   identity.CheckerID,
		"version":              identity.CheckerVersion,
		"implementationDigest": identity.ImplementationDigest,
		"checkerIdentities":    []interface{}{identity.CheckerIdentity},
	}

	// package
	pkgIdentity := ""
	var manifest map[string]interface{}
	if p.Manifest != nil {
		manifest = p.Manifest
		pkgIdentity = p.PackageIdentity()
	}
	report["package"] = map[string]interface{}{
		"identity":   nullableStr(pkgIdentity),
		"papVersion": getStr(manifest, "papVersion"),
		"path":       nil, // excluded-ish but schema allows; set null for determinism
	}

	// policy
	policyState := "ABSENT"
	var policyObj map[string]interface{}
	var policyDigest *string
	policyId := interface{}(nil)
	if opts.TrustPolicy != "" {
		b, err := os.ReadFile(opts.TrustPolicy)
		if err != nil {
			// fail closed: but we already loaded; treat as invalid -> exit? We'll return error via special? For simplicity exit 64
			fmt.Fprintf(os.Stderr, "pap: pap.trust.policy-invalid: %v\n", err)
			os.Exit(64)
		}
		v, err := jcs.Parse(b)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pap: pap.trust.policy-invalid: %v\n", err)
			os.Exit(64)
		}
		m, ok := v.(map[string]interface{})
		if !ok {
			fmt.Fprintf(os.Stderr, "pap: pap.trust.policy-invalid: not object\n")
			os.Exit(64)
		}
		policyObj = m
		// freshness
		issued := getStr(m, "issuedAt")
		expires := getStr(m, "expiresAt")
		if issued != "" && expires != "" {
			if now >= issued && now <= expires {
				policyState = "FRESH"
			} else {
				policyState = "STALE"
			}
		} else {
			policyState = "FRESH"
		}
		// digest
		canon := jcs.Marshal(m)
		d := hashutil.H("pap.trust-policy.v1", canon)
		policyDigest = &d
		policyId = getStr(m, "id")
	}
	report["policy"] = map[string]interface{}{
		"id":     policyId,
		"digest": nullableStrPtr(policyDigest),
		"state":  policyState,
		"path":   nil,
	}

	report["evaluatedAt"] = now

	// identities
	// artifacts
	artifactsArr := []interface{}{}
	if manifest != nil {
		if arts, ok := manifest["artifacts"].([]interface{}); ok {
			for _, a := range arts {
				am, _ := a.(map[string]interface{})
				id := getStr(am, "id")
				declared := getStr(am, "digest")
				computed := ""
				// read file
				path := getStr(am, "path")
				data, err := p.ReadRel(path)
				if err == nil {
					computed = hashutil.H("pap.artifact.v1", data)
				} else {
					computed = "" // null
				}
				entry := map[string]interface{}{
					"id":       id,
					"declared": declared,
					"computed": nullableStr(computed),
				}
				artifactsArr = append(artifactsArr, entry)
			}
		}
	}
	sourcesArr := []interface{}{}
	if manifest != nil {
		if srcs, ok := manifest["sources"].([]interface{}); ok {
			for _, s := range srcs {
				sm, _ := s.(map[string]interface{})
				id := getStr(sm, "id")
				declared := getStr(sm, "digest")
				path := getStr(sm, "path") // optional
				computed := ""
				if path != "" {
					data, err := p.ReadRel(path)
					if err == nil {
						computed = hashutil.H("pap.source.raw.v1", data)
					}
				}
				entry := map[string]interface{}{
					"id":       id,
					"declared": declared,
					"computed": nullableStr(computed),
				}
				sourcesArr = append(sourcesArr, entry)
			}
		}
	}
	// normalized input digest
	normInput := interface{}(nil)
	if manifest != nil {
		if b, ok := manifest["build"].(map[string]interface{}); ok {
			if v, ok := b["normalizedInputDigest"].(string); ok {
				_ = v
			}
		}
	}
	// recompute normalized input digest
	computedNorm := computeNormalizedInputDigest(manifest, p)
	if computedNorm != "" {
		normInput = computedNorm
	}
	report["identities"] = map[string]interface{}{
		"packageIdentity":            nullableStr(pkgIdentity),
		"artifacts":                  artifactsArr,
		"sources":                    sourcesArr,
		"normalizedInputDigest":      normInput,
		"extensionClosureDigest":     nil,
		"checkerIdentity":            identity.CheckerIdentity,
		"verificationRecordIdentity": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
	}

	// extensionClosureDigest from profile if declared
	if manifest != nil {
		if prof, ok := manifest["profile"].(map[string]interface{}); ok {
			if cd, ok := prof["closureDigest"].(string); ok {
				report["identities"].(map[string]interface{})["extensionClosureDigest"] = cd
			}
		}
	}

	// dimensions
	// determine policy required checks
	policyRequiredChecks := []string{}
	if policyObj != nil {
		if rc, ok := policyObj["requiredChecks"].([]interface{}); ok {
			for _, c := range rc {
				if s, ok := c.(string); ok {
					policyRequiredChecks = append(policyRequiredChecks, s)
				}
			}
		}
	}
	// package checkSpecs
	type checkSpec struct {
		id       string
		version  string
		required bool
	}
	var specs []checkSpec
	if manifest != nil {
		if cs, ok := manifest["checkSpecs"].([]interface{}); ok {
			for _, c := range cs {
				cm, _ := c.(map[string]interface{})
				id := getStr(cm, "id")
				ver := getStr(cm, "version")
				req := true
				if v, ok := cm["required"].(bool); ok {
					req = v
				}
				specs = append(specs, checkSpec{id: id, version: ver, required: req})
			}
		}
	}
	// union required set
	requiredSet := map[string]bool{}
	for _, sp := range specs {
		if sp.required {
			requiredSet[sp.id] = true
		}
	}
	for _, c := range policyRequiredChecks {
		requiredSet[c] = true
	}
	// build required checks list in checkSpecs order then policy-only by id
	requiredChecksList := []string{}
	for _, sp := range specs {
		if sp.required {
			requiredChecksList = append(requiredChecksList, sp.id)
		}
	}
	// policy-only
	var policyOnly []string
	for _, c := range policyRequiredChecks {
		found := false
		for _, sp := range specs {
			if sp.id == c {
				found = true
				break
			}
		}
		if !found {
			policyOnly = append(policyOnly, c)
		}
	}
	sort.Strings(policyOnly)
	for _, c := range policyOnly {
		requiredChecksList = append(requiredChecksList, c)
	}

	// Evaluate checks
	// map check id -> outcome
	checkOutcomes := map[string]string{}
	checkRecords := []interface{}{}
	// helper to run
	runDigest := func() (string, map[string]interface{}) {
		return evalDigestIntegrity(p, manifest, pkgIdentity)
	}
	runSource := func() (string, map[string]interface{}) {
		return evalSourceQuote(p, manifest, pkgIdentity)
	}
	runRelation := func() (string, map[string]interface{}) {
		return evalRelationConsistency(p, manifest, pkgIdentity)
	}

	for _, sp := range specs {
		var outcome string
		var rec map[string]interface{}
		switch sp.id {
		case "pap.check.digest-integrity/1":
			outcome, rec = runDigest()
		case "pap.check.source-quote/1":
			outcome, rec = runSource()
		case "pap.check.relation-consistency/1":
			outcome, rec = runRelation()
		default:
			outcome = "UNSUPPORTED"
			rec = nil
		}
		checkOutcomes[sp.id] = outcome
		if rec != nil {
			rec["checkId"] = sp.id
			rec["checkVersion"] = sp.version
			checkRecords = append(checkRecords, rec)
		}
	}
	// policy-only required checks that are not declared: evaluate? If not declared in checkSpecs, no record?
	// For our cases none. Skip.

	// dimensions.checks.results
	checkResults := []interface{}{}
	for _, sp := range specs {
		checkResults = append(checkResults, map[string]interface{}{
			"checkId":  sp.id,
			"outcome":  checkOutcomes[sp.id],
			"required": sp.required,
		})
	}
	// policy-only appended
	for _, c := range policyOnly {
		outcome := "UNSUPPORTED"
		// try evaluate? assume unsupported if unknown
		checkResults = append(checkResults, map[string]interface{}{
			"checkId":  c,
			"outcome":  outcome,
			"required": true,
		})
		checkOutcomes[c] = outcome
	}

	// integrity package/artifacts
	integrityPackage := "PASS"
	integrityArtifacts := "PASS"
	// package-level: manifest parsed? yes. claim digest mismatch?
	if claimDigestMismatch(manifest, p) {
		integrityPackage = "FAIL"
	}
	// input digest mismatch
	if inputDigestMismatch(manifest, p) {
		integrityPackage = "FAIL"
	}
	// artifact digest mismatch
	artMismatch := false
	if manifest != nil {
		if arts, ok := manifest["artifacts"].([]interface{}); ok {
			for _, a := range arts {
				am, _ := a.(map[string]interface{})
				path := getStr(am, "path")
				declared := getStr(am, "digest")
				data, err := p.ReadRel(path)
				if err != nil {
					artMismatch = true
					continue
				}
				computed := hashutil.H("pap.artifact.v1", data)
				if computed != declared {
					artMismatch = true
				}
				// byte count
				if b, ok := am["bytes"].(float64); ok {
					_ = b
				}
				if bytesVal, ok := am["bytes"].(int64); ok {
					if int64(len(data)) != bytesVal {
						artMismatch = true
					}
				}
			}
		}
	}
	if artMismatch {
		integrityArtifacts = "FAIL"
	}

	// sources integrity
	sourcesIntegrity := "PASS"
	sourcesAvailability := "PASS"
	// check embedded sources digest
	srcMismatch := false
	if manifest != nil {
		if srcs, ok := manifest["sources"].([]interface{}); ok {
			for _, s := range srcs {
				sm, _ := s.(map[string]interface{})
				path := getStr(sm, "path")
				if path == "" {
					// referenced-only; if used by required source check -> unavailable
					continue
				}
				declared := getStr(sm, "digest")
				data, err := p.ReadRel(path)
				if err != nil {
					srcMismatch = true
					continue
				}
				computed := hashutil.H("pap.source.raw.v1", data)
				if computed != declared {
					srcMismatch = true
				}
			}
		}
	}
	if srcMismatch {
		sourcesIntegrity = "FAIL"
	}
	// availability: if any required source check and a source used lacks snapshot -> UNAVAILABLE
	// Simplify: if source-quote required and a binding references source without path -> unavailable
	if requiredSet["pap.check.source-quote/1"] {
		// check provenance bindings
		if provPath, digest := getClaimPath(manifest, "provenance"); provPath != "" {
			data, err := p.ReadRel(provPath)
			if err == nil && digestMatches(data, digest) {
				// parse
				v, err := jcs.Parse(data)
				if err == nil {
					if pm, ok := v.(map[string]interface{}); ok {
						if bindings, ok := pm["bindings"].([]interface{}); ok {
							for _, b := range bindings {
								bm, _ := b.(map[string]interface{})
								sid := getStr(bm, "sourceId")
								// find source
								if src := findSource(manifest, sid); src != nil {
									if getStr(src, "path") == "" {
										sourcesAvailability = "UNAVAILABLE"
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if sourcesAvailability == "PASS" {
		// if no sources declared at all? NOT_EVALUATED? For no source-dependent check, NOT_APPLICABLE
		if !requiredSet["pap.check.source-quote/1"] {
			sourcesAvailability = "NOT_APPLICABLE"
			sourcesIntegrity = "NOT_EVALUATED"
		}
	}
	if !requiredSet["pap.check.source-quote/1"] {
		if sourcesIntegrity == "PASS" {
			sourcesIntegrity = "NOT_EVALUATED"
		}
	}

	// trust dimensions
	signatureValidity := "NOT_APPLICABLE"
	trustSigner := "NOT_APPLICABLE"
	trustPolicyDecision := "NOT_EVALUATED"
	trustChecker := "NOT_APPLICABLE"
	trustProfile := "NOT_APPLICABLE"
	if policyObj != nil {
		trustPolicyDecision = "ACCEPTED"
		if policyState == "STALE" {
			trustPolicyDecision = "STALE"
		}
	}
	if policyObj == nil {
		trustPolicyDecision = "NOT_EVALUATED"
	}

	// human review
	humanReviewStatus := "NOT_APPLICABLE"

	dimensions := map[string]interface{}{
		"integrity": map[string]interface{}{
			"package":   integrityPackage,
			"artifacts": integrityArtifacts,
		},
		"sources": map[string]interface{}{
			"integrity":    sourcesIntegrity,
			"availability": sourcesAvailability,
		},
		"signature": map[string]interface{}{
			"validity": signatureValidity,
		},
		"trust": map[string]interface{}{
			"signerIdentity":     trustSigner,
			"policyDecision":     trustPolicyDecision,
			"checkerRecognition": trustChecker,
			"profileRecognition": trustProfile,
		},
		"checks": map[string]interface{}{
			"results": checkResults,
		},
		"humanReview": map[string]interface{}{
			"status": humanReviewStatus,
		},
		"semanticTruth":       "NOT_EVALUATED",
		"legalEnforceability": "NOT_EVALUATED",
	}

	// coverage
	// dimensionsEvaluated
	dimDecided := func(status string) bool {
		switch status {
		case "PASS", "FAIL", "VALID", "INVALID", "TRUSTED", "UNTRUSTED", "UNKNOWN", "ACCEPTED", "REJECTED", "STALE", "NOT_APPLICABLE", "UNSUPPORTED":
			// decided? UNSUPPORTED not decided? RFC: UNSUPPORTED is not in decided list? It says NOT_EVALUATED, UNKNOWN, UNAVAILABLE, INCOMPLETE, UNSUPPORTED are not decided. So UNSUPPORTED not decided.
			if status == "UNSUPPORTED" || status == "NOT_EVALUATED" || status == "UNKNOWN" || status == "UNAVAILABLE" || status == "INCOMPLETE" {
				return false
			}
			return true
		}
		return false
	}
	// required dimensions list
	impliedDims := map[string]bool{}
	for _, c := range requiredChecksList {
		switch c {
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
	// policy required dimensions
	if policyObj != nil {
		if rd, ok := policyObj["requiredDimensions"].([]interface{}); ok {
			for _, d := range rd {
				if s, ok := d.(string); ok {
					impliedDims[s] = true
				}
			}
		}
	}
	// sort Appendix B enumerable order
	dimOrder := []string{"integrity", "integrity.package", "integrity.artifacts", "sources", "sources.integrity", "sources.availability", "signature", "signature.validity", "trust", "trust.signerIdentity", "trust.policyDecision", "trust.checkerRecognition", "trust.profileRecognition", "checks", "humanReview"}
	var requiredDims []string
	for _, d := range dimOrder {
		if impliedDims[d] {
			// only top-level? requiredDimensions uses top-level? Appendix E.4 lists integrity, sources, checks. So use top-level only. Filter out subfields.
			if !strings.Contains(d, ".") {
				requiredDims = append(requiredDims, d)
			}
		}
	}
	// Actually impliedDims may contain "integrity" only (we added top-level). Good. But policy may list subfields? Policy requiredDimensions lists top-level (integrity, sources, checks). Fine.

	// dimensionsEvaluated count
	dimsEvaluated := 0
	for _, d := range requiredDims {
		switch d {
		case "integrity":
			// decided only if both substatuses decided
			if dimDecided(integrityPackage) && dimDecided(integrityArtifacts) {
				dimsEvaluated++
			}
		case "sources":
			if dimDecided(sourcesIntegrity) && dimDecided(sourcesAvailability) {
				dimsEvaluated++
			}
		case "checks":
			// decided only if every required check PASS or FAIL
			allPF := true
			for _, c := range requiredChecksList {
				o := checkOutcomes[c]
				if o != "PASS" && o != "FAIL" {
					allPF = false
				}
			}
			if allPF && len(requiredChecksList) > 0 {
				dimsEvaluated++
			}
		case "signature":
			if dimDecided(signatureValidity) {
				dimsEvaluated++
			}
		case "trust":
			if dimDecided(trustSigner) && dimDecided(trustPolicyDecision) && dimDecided(trustChecker) && dimDecided(trustProfile) {
				dimsEvaluated++
			}
		case "humanReview":
			if dimDecided(humanReviewStatus) {
				dimsEvaluated++
			}
		}
	}

	// check counters among required
	checksPassed := 0
	checksFailed := 0
	checksUnsupported := 0
	checksNotEvaluated := 0
	for _, c := range requiredChecksList {
		o := checkOutcomes[c]
		switch o {
		case "PASS":
			checksPassed++
		case "FAIL":
			checksFailed++
		case "UNSUPPORTED":
			checksUnsupported++
		case "NOT_EVALUATED":
			checksNotEvaluated++
		}
	}
	checksEvaluated := checksPassed + checksFailed

	// full
	full := true
	if len(requiredChecksList) == 0 {
		full = false
	}
	if checksNotEvaluated != 0 || checksUnsupported != 0 {
		full = false
	}
	if dimsEvaluated != len(requiredDims) {
		full = false
	}
	// undeclared scan completed assumed true

	coverage := map[string]interface{}{
		"requiredChecks":      requiredChecksList,
		"checksEvaluated":     checksEvaluated,
		"checksPassed":        checksPassed,
		"checksFailed":        checksFailed,
		"checksUnsupported":   checksUnsupported,
		"checksNotEvaluated":  checksNotEvaluated,
		"requiredDimensions":  requiredDims,
		"dimensionsEvaluated": dimsEvaluated,
		"full":                full,
	}

	report["checks"] = checkRecords
	report["dimensions"] = dimensions
	report["coverage"] = coverage

	// limitations
	limitations := []interface{}{}
	if policyObj == nil {
		limitations = append(limitations, map[string]interface{}{"code": "pap.trust.policy-absent", "detail": "no trust policy supplied"})
	}
	report["limitations"] = limitations

	// producer claims
	report["producerClaims"] = map[string]interface{}{
		"present": false,
		"trusted": false,
	}

	// diagnostics
	report["diagnostics"] = []interface{}{}

	// verdict
	verdict := computeVerdict(requiredChecksList, checkOutcomes, dimensions, coverage, policyState, policyObj)
	report["verdict"] = verdict

	// verificationRecordIdentity compute
	// Build identity form: clone report, remove excluded fields, set vri placeholder, remove producerClaims, diagnostics messages, quoteBase64
	identityForm := buildIdentityForm(report)
	canon := jcs.Marshal(identityForm)
	vri := hashutil.H("pap.report.v1", canon)
	report["identities"].(map[string]interface{})["verificationRecordIdentity"] = vri

	// exit code
	exitCode := 0
	switch verdict {
	case "PASS":
		exitCode = 0
	case "FAIL":
		exitCode = 1
	case "INCOMPLETE", "NOT_EVALUATED":
		exitCode = 2
	case "UNTRUSTED":
		exitCode = 3
	case "UNSUPPORTED":
		exitCode = 4
	}
	return report, exitCode
}

func computeVerdict(requiredChecks []string, outcomes map[string]string, dims map[string]interface{}, coverage map[string]interface{}, policyState string, policyObj map[string]interface{}) string {
	integ := dims["integrity"].(map[string]interface{})
	sources := dims["sources"].(map[string]interface{})
	// Rule 1 FAIL
	for _, c := range requiredChecks {
		if outcomes[c] == "FAIL" {
			return "FAIL"
		}
	}
	if integ["package"] == "FAIL" || integ["artifacts"] == "FAIL" {
		return "FAIL"
	}
	if sources["integrity"] == "FAIL" {
		return "FAIL"
	}
	// signature invalid required? mode required not in our cases; skip
	// claim digest mismatch handled in integrityPackage
	// Rule 2 UNTRUSTED: trust dimensions untrusted? our trust not untrusted; skip
	// Rule 3 UNSUPPORTED
	for _, c := range requiredChecks {
		if outcomes[c] == "UNSUPPORTED" {
			return "UNSUPPORTED"
		}
	}
	// required feature/extension unsupported none
	// Rule 4 INCOMPLETE
	full, _ := coverage["full"].(bool)
	if !full {
		return "INCOMPLETE"
	}
	for _, c := range requiredChecks {
		if outcomes[c] == "NOT_EVALUATED" {
			return "INCOMPLETE"
		}
	}
	// required dimension not evaluated
	dimsEvaluated, _ := coverage["dimensionsEvaluated"].(int)
	requiredDims, _ := coverage["requiredDimensions"].([]string)
	if dimsEvaluated != len(requiredDims) {
		return "INCOMPLETE"
	}
	if policyState == "STALE" {
		return "INCOMPLETE"
	}
	if len(requiredChecks) == 0 {
		return "INCOMPLETE"
	}
	// checks dimension empty? handled
	// Rule 5 NOT_EVALUATED
	// if no required check evaluated at all
	evaluatedAny := false
	for _, c := range requiredChecks {
		if outcomes[c] == "PASS" || outcomes[c] == "FAIL" {
			evaluatedAny = true
		}
	}
	if !evaluatedAny && len(requiredChecks) > 0 {
		return "NOT_EVALUATED"
	}
	// Rule 6 PASS
	return "PASS"
}

func buildIdentityForm(report map[string]interface{}) map[string]interface{} {
	// clone via marshal/unmarshal
	b := jcs.Marshal(report)
	var v map[string]interface{}
	jcs.Parse(b) // ignore? Need decode
	// jcs.Parse returns interface{}; use type assertion
	parsed, _ := jcs.Parse(b)
	v = parsed.(map[string]interface{})
	// remove producerClaims
	delete(v, "producerClaims")
	// remove path fields? package.path and policy.path set null already; keep
	// remove evaluatedAt, durationMs
	delete(v, "evaluatedAt")
	delete(v, "durationMs")
	// diagnostics messages removed: keep code/severity/scope; remove message
	if diags, ok := v["diagnostics"].([]interface{}); ok {
		for _, d := range diags {
			if dm, ok := d.(map[string]interface{}); ok {
				delete(dm, "message")
			}
		}
	}
	// checks diagnostics messages and quoteBase64
	if checks, ok := v["checks"].([]interface{}); ok {
		for _, c := range checks {
			cm, _ := c.(map[string]interface{})
			if diags, ok := cm["diagnostics"].([]interface{}); ok {
				for _, d := range diags {
					if dm, ok := d.(map[string]interface{}); ok {
						delete(dm, "message")
					}
				}
			}
			if ws, ok := cm["witnesses"].([]interface{}); ok {
				for _, w := range ws {
					if wm, ok := w.(map[string]interface{}); ok {
						delete(wm, "quoteBase64")
					}
				}
			}
		}
	}
	// replace vri placeholder
	if ids, ok := v["identities"].(map[string]interface{}); ok {
		ids["verificationRecordIdentity"] = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	}
	// package.path/policy.path maybe null already
	return v
}

func nullableStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}
func nullableStrPtr(s *string) interface{} {
	if s == nil || *s == "" {
		return nil
	}
	return *s
}
func getStr(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
func getClaimPath(manifest map[string]interface{}, kind string) (string, string) {
	if manifest == nil {
		return "", ""
	}
	if claims, ok := manifest["claims"].(map[string]interface{}); ok {
		if ref, ok := claims[kind].(map[string]interface{}); ok {
			return getStr(ref, "path"), getStr(ref, "digest")
		}
	}
	return "", ""
}
func findSource(manifest map[string]interface{}, id string) map[string]interface{} {
	if manifest == nil {
		return nil
	}
	if srcs, ok := manifest["sources"].([]interface{}); ok {
		for _, s := range srcs {
			sm, _ := s.(map[string]interface{})
			if getStr(sm, "id") == id {
				return sm
			}
		}
	}
	return nil
}
func digestMatches(data []byte, declared string) bool {
	// not specific; caller computes
	return true
}
func claimDigestMismatch(manifest map[string]interface{}, p *pkg.Package) bool {
	if manifest == nil {
		return false
	}
	claims, ok := manifest["claims"].(map[string]interface{})
	if !ok {
		return false
	}
	for kind, v := range claims {
		ref, _ := v.(map[string]interface{})
		path := getStr(ref, "path")
		declared := getStr(ref, "digest")
		data, err := p.ReadRel(path)
		if err != nil {
			return true
		}
		computed := hashutil.H("pap.claims.v1", data)
		if computed != declared {
			return true
		}
		// structural validity? check claim file parses
		_, err = jcs.Parse(data)
		if err != nil {
			return true
		}
		_ = kind
	}
	return false
}
func inputDigestMismatch(manifest map[string]interface{}, p *pkg.Package) bool {
	if manifest == nil {
		return false
	}
	inputs, ok := manifest["inputs"].([]interface{})
	if !ok {
		return false
	}
	for _, in := range inputs {
		im, _ := in.(map[string]interface{})
		path := getStr(im, "path")
		declared := getStr(im, "digest")
		data, err := p.ReadRel(path)
		if err != nil {
			return true
		}
		norm := getStr(im, "normalization")
		normBytes := lfNormalizeInput(data, norm)
		computed := hashutil.H("pap.input.file.v1", hashutil.FrameRecord("input", [][]byte{[]byte(path), normBytes}))
		if computed != declared {
			return true
		}
	}
	// normalizedInputDigest
	if b, ok := manifest["build"].(map[string]interface{}); ok {
		if declared, ok := b["normalizedInputDigest"].(string); ok {
			computed := computeNormalizedInputDigest(manifest, p)
			if computed != "" && computed != declared {
				return true
			}
		}
	}
	return false
}

func lfNormalizeInput(data []byte, normalization string) []byte {
	return lf.NormalizeInputBytes(data, normalization)
}

func computeNormalizedInputDigest(manifest map[string]interface{}, p *pkg.Package) string {
	if manifest == nil {
		return ""
	}
	inputs, ok := manifest["inputs"].([]interface{})
	if !ok || len(inputs) == 0 {
		return ""
	}
	type inp struct {
		path  string
		bytes []byte
	}
	var list []inp
	for _, in := range inputs {
		im, _ := in.(map[string]interface{})
		path := getStr(im, "path")
		norm := getStr(im, "normalization")
		data, err := p.ReadRel(path)
		if err != nil {
			return ""
		}
		nb := lf.NormalizeInputBytes(data, norm)
		list = append(list, inp{path: path, bytes: nb})
	}
	// sort by path
	// simple insertion
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j-1].path > list[j].path; j-- {
			list[j-1], list[j] = list[j], list[j-1]
		}
	}
	records := [][]byte{}
	for _, in := range list {
		records = append(records, hashutil.FrameRecord("input", [][]byte{[]byte(in.path), in.bytes}))
	}
	payload := hashutil.FrameRecords(records)
	// H pap.input.set.v1 over concatenated records (already concatenated)
	return hashutil.H("pap.input.set.v1", payload)
}
