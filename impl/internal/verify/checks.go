package verify

import (
	"fmt"
	"sort"

	"pap-verifier/internal/hashutil"
	"pap-verifier/internal/identity"
	"pap-verifier/internal/jcs"
	"pap-verifier/internal/lf"
	"pap-verifier/internal/pkg"
)

func evalDigestIntegrity(p *pkg.Package, manifest map[string]interface{}, pkgIdentity string) (string, map[string]interface{}) {
	rec := map[string]interface{}{}
	rec["subjectDigests"] = map[string]interface{}{}
	sd := rec["subjectDigests"].(map[string]interface{})
	sd["package"] = pkgIdentity

	// artifacts
	artSubjects := []interface{}{}
	artScope := []string{}
	witnesses := []interface{}{}
	// sources
	srcSubjects := []interface{}{}
	srcScope := []string{}
	// inputs
	inpSubjects := []interface{}{}
	// claims
	claimSubjects := []interface{}{}

	outcome := "PASS"
	missing := false
	mismatch := false

	// artifacts in manifest order
	if manifest != nil {
		if arts, ok := manifest["artifacts"].([]interface{}); ok {
			for _, a := range arts {
				am, _ := a.(map[string]interface{})
				id := getStr(am, "id")
				declared := getStr(am, "digest")
				path := getStr(am, "path")
				artScope = append(artScope, id)
				artSubjects = append(artSubjects, map[string]interface{}{"id": id, "digest": declared})
				data, err := p.ReadRel(path)
				computed := ""
				if err != nil {
					missing = true
					computed = ""
				} else {
					computed = hashutil.H("pap.artifact.v1", data)
					if computed != declared {
						mismatch = true
					}
					// byte count
					if bc, ok := am["bytes"].(int64); ok {
						if int64(len(data)) != bc {
							mismatch = true
						}
					} else if bc, ok := am["bytes"].(float64); ok {
						if int64(len(data)) != int64(bc) {
							mismatch = true
						}
					}
				}
				witnesses = append(witnesses, map[string]interface{}{
					"type":      "recomputed-digest",
					"subject":   map[string]interface{}{"kind": "artifact", "id": id},
					"algorithm": "sha256",
					"declared":  declared,
					"computed":  nullableStr(computed),
				})
			}
		}
	}

	// embedded sources in manifest order
	if manifest != nil {
		if srcs, ok := manifest["sources"].([]interface{}); ok {
			for _, s := range srcs {
				sm, _ := s.(map[string]interface{})
				id := getStr(sm, "id")
				declared := getStr(sm, "digest")
				path := getStr(sm, "path")
				if path == "" {
					continue // referenced-only not compared
				}
				srcScope = append(srcScope, id)
				srcSubjects = append(srcSubjects, map[string]interface{}{"id": id, "digest": declared})
				data, err := p.ReadRel(path)
				computed := ""
				if err != nil {
					missing = true
				} else {
					computed = hashutil.H("pap.source.raw.v1", data)
					if computed != declared {
						mismatch = true
					}
				}
				witnesses = append(witnesses, map[string]interface{}{
					"type":      "recomputed-digest",
					"subject":   map[string]interface{}{"kind": "source", "id": id},
					"algorithm": "sha256",
					"declared":  declared,
					"computed":  nullableStr(computed),
				})
			}
		}
	}

	// inputs in manifest order
	if manifest != nil {
		if ins, ok := manifest["inputs"].([]interface{}); ok {
			for _, in := range ins {
				im, _ := in.(map[string]interface{})
				id := getStr(im, "id")
				declared := getStr(im, "digest")
				path := getStr(im, "path")
				norm := getStr(im, "normalization")
				inpSubjects = append(inpSubjects, map[string]interface{}{"id": id, "digest": declared})
				data, err := p.ReadRel(path)
				computed := ""
				if err != nil {
					missing = true
				} else {
					nb := lf.NormalizeInputBytes(data, norm)
					computed = hashutil.H("pap.input.file.v1", hashutil.FrameRecord("input", [][]byte{[]byte(path), nb}))
					if computed != declared {
						mismatch = true
					}
				}
				witnesses = append(witnesses, map[string]interface{}{
					"type":      "recomputed-digest",
					"subject":   map[string]interface{}{"kind": "input", "id": id},
					"algorithm": "sha256",
					"declared":  declared,
					"computed":  nullableStr(computed),
				})
			}
		}
	}

	// normalizedInputDigest compare
	if manifest != nil {
		if b, ok := manifest["build"].(map[string]interface{}); ok {
			if declared, ok := b["normalizedInputDigest"].(string); ok && declared != "" {
				computed := computeNormalizedInputDigest(manifest, p)
				if computed == "" {
					missing = true
				} else if computed != declared {
					mismatch = true
				}
			}
		}
	}

	// claims in manifest order (provenance, relations, producerReport, reviews)
	claimOrder := []string{"provenance", "relations", "producerReport", "reviews"}
	if manifest != nil {
		if claims, ok := manifest["claims"].(map[string]interface{}); ok {
			for _, kind := range claimOrder {
				ref, ok := claims[kind].(map[string]interface{})
				if !ok {
					continue
				}
				path := getStr(ref, "path")
				declared := getStr(ref, "digest")
				claimSubjects = append(claimSubjects, map[string]interface{}{"kind": kind, "digest": declared})
				data, err := p.ReadRel(path)
				computed := ""
				if err != nil {
					missing = true
				} else {
					computed = hashutil.H("pap.claims.v1", data)
					if computed != declared {
						mismatch = true
					}
				}
				witnesses = append(witnesses, map[string]interface{}{
					"type":      "recomputed-digest",
					"subject":   map[string]interface{}{"kind": "claim", "id": kind},
					"algorithm": "sha256",
					"declared":  declared,
					"computed":  nullableStr(computed),
				})
			}
		}
	}

	sd["artifacts"] = artSubjects
	sd["sources"] = srcSubjects
	sd["inputs"] = inpSubjects
	sd["claims"] = claimSubjects

	// scope
	rec["scope"] = map[string]interface{}{
		"artifacts": artScope,
		"sources":   srcScope,
	}

	if missing {
		outcome = "NOT_EVALUATED"
	} else if mismatch {
		outcome = "FAIL"
	} else {
		outcome = "PASS"
	}

	rec["outcome"] = outcome
	rec["witnesses"] = witnesses
	rec["diagnostics"] = []interface{}{}
	// checker
	rec["checker"] = map[string]interface{}{
		"id":                   identity.CheckerID,
		"version":              identity.CheckerVersion,
		"implementationDigest": identity.ImplementationDigest,
	}
	return outcome, rec
}

func evalSourceQuote(p *pkg.Package, manifest map[string]interface{}, pkgIdentity string) (string, map[string]interface{}) {
	rec := map[string]interface{}{}
	sd := map[string]interface{}{}
	sd["package"] = pkgIdentity
	rec["subjectDigests"] = sd

	witnesses := []interface{}{}
	scopeSources := []string{}
	bindingsCount := 0
	evaluatedCount := 0
	unavailableCount := 0

	outcome := "PASS"
	missingClaim := false
	dupFound := false

	// claim path
	provPath, provDigest := getClaimPath(manifest, "provenance")
	if provPath == "" {
		// absent claim
		missingClaim = true
	} else {
		data, err := p.ReadRel(provPath)
		if err != nil {
			missingClaim = true
		} else {
			// verify digest
			computed := hashutil.H("pap.claims.v1", data)
			if computed != provDigest {
				// claim mismatch; treat as package integrity fail, but check?
			}
			v, err := jcs.Parse(data)
			if err != nil {
				missingClaim = true
			} else {
				pm, _ := v.(map[string]interface{})
				// sources used
				srcDigestMap := map[string]string{}
				srcSubjects := []interface{}{}
				srcSet := map[string]bool{}
				if bindings, ok := pm["bindings"].([]interface{}); ok {
					bindingsCount = len(bindings)
					// duplicate detection
					seenBindingID := map[string]bool{}
					seenTuple := map[string]bool{}
					for _, b := range bindings {
						bm, _ := b.(map[string]interface{})
						bid := getStr(bm, "id")
						eid := getStr(bm, "entityId")
						sid := getStr(bm, "sourceId")
						loc, _ := bm["locator"].(map[string]interface{})
						start := int64(0)
						end := int64(0)
						if v, ok := loc["start"].(int64); ok {
							start = v
						}
						if v, ok := loc["start"].(float64); ok {
							start = int64(v)
						}
						if v, ok := loc["end"].(int64); ok {
							end = v
						}
						if v, ok := loc["end"].(float64); ok {
							end = int64(v)
						}
						tuple := eid + "|" + sid + "|" + fmt.Sprintf("%d|%d", start, end)
						if seenBindingID[bid] || seenTuple[tuple] {
							dupFound = true
						}
						seenBindingID[bid] = true
						seenTuple[tuple] = true
						sid2 := sid
						if !srcSet[sid2] {
							srcSet[sid2] = true
							scopeSources = append(scopeSources, sid2)
							if src := findSource(manifest, sid2); src != nil {
								srcDigestMap[sid2] = getStr(src, "digest")
								srcSubjects = append(srcSubjects, map[string]interface{}{"id": sid2, "digest": getStr(src, "digest")})
							}
						}
					}
				}
				sd["sources"] = srcSubjects
				sd["claims"] = []interface{}{map[string]interface{}{"kind": "provenance", "digest": provDigest}}

				// process bindings
				hasUnavailable := false
				hasVerified := false
				hasFailure := false
				allUnavailable := true
				if bindings, ok := pm["bindings"].([]interface{}); ok {
					for _, b := range bindings {
						bm, _ := b.(map[string]interface{})
						sid := getStr(bm, "sourceId")
						src := findSource(manifest, sid)
						// resolve source snapshot
						if src == nil || getStr(src, "path") == "" {
							// unavailable
							unavailableCount++
							hasUnavailable = true
							continue
						}
						allUnavailable = false
						// read source
						srcPath := getStr(src, "path")
						srcData, err := p.ReadRel(srcPath)
						if err != nil {
							unavailableCount++
							hasUnavailable = true
							continue
						}
						srcDigest := hashutil.H("pap.source.raw.v1", srcData)
						// range
						loc, _ := bm["locator"].(map[string]interface{})
						start := int64(0)
						end := int64(0)
						if v, ok := loc["start"].(int64); ok {
							start = v
						} else if v, ok := loc["start"].(float64); ok {
							start = int64(v)
						}
						if v, ok := loc["end"].(int64); ok {
							end = v
						} else if v, ok := loc["end"].(float64); ok {
							end = int64(v)
						}
						srcLen := int64(len(srcData))
						if start < 0 || end < start || end > srcLen {
							// F73 repair: a binding whose range fails step 2 of RFC 8.5
							// is NOT evaluated - step 4 says it emits no span, and the
							// 8.2 evidence table asks for one source-span per evaluated
							// binding. Counting it here made scope.evaluated contradict
							// the witness list. The reference reports evaluated: 0.
							hasFailure = true
							continue
						}
						extracted := srcData[start:end]
						extractedDigest := hashutil.H("pap.quote.v1", extracted)
						// quote digest declared
						qm, _ := bm["quote"].(map[string]interface{})
						quoteDigest := getStr(qm, "digest")
						if extractedDigest != quoteDigest {
							hasFailure = true
						}
						hasVerified = hasVerified || (extractedDigest == quoteDigest)
						evaluatedCount++
						// emit span
						witnesses = append(witnesses, map[string]interface{}{
							"type":            "source-span",
							"sourceId":        sid,
							"sourceDigest":    srcDigest,
							"range":           map[string]interface{}{"start": start, "end": end},
							"quoteDigest":     quoteDigest,
							"extractedDigest": extractedDigest,
						})
					}
				}

				// determine outcome
				if bindingsCount == 0 {
					outcome = "PASS"
				} else if hasFailure || dupFound {
					outcome = "FAIL"
				} else if hasUnavailable && !hasVerified && allUnavailable {
					outcome = "NOT_EVALUATED"
				} else if hasUnavailable {
					outcome = "NOT_EVALUATED"
				} else {
					outcome = "PASS"
				}
				// partial diagnostic not needed
				_ = hasVerified
			}
		}
	}

	if missingClaim {
		outcome = "NOT_EVALUATED"
		// no witnesses
		witnesses = []interface{}{}
		sd["sources"] = []interface{}{}
		sd["claims"] = []interface{}{}
	}

	// sort scope sources
	sort.Strings(scopeSources)

	rec["scope"] = map[string]interface{}{
		"sources":     scopeSources,
		"bindings":    bindingsCount,
		"evaluated":   evaluatedCount,
		"unavailable": unavailableCount,
	}

	sd["sources"] = func() []interface{} {
		// rebuild from scopeSources? we may have set earlier; ensure not nil
		if v, ok := sd["sources"].([]interface{}); ok {
			return v
		}
		return []interface{}{}
	}()

	rec["outcome"] = outcome
	rec["witnesses"] = witnesses
	rec["diagnostics"] = []interface{}{}
	rec["checker"] = map[string]interface{}{
		"id":                   identity.CheckerID,
		"version":              identity.CheckerVersion,
		"implementationDigest": identity.ImplementationDigest,
	}
	// ensure subjectDigests has claims
	if _, ok := sd["claims"]; !ok {
		sd["claims"] = []interface{}{}
	}
	if _, ok := sd["sources"]; !ok {
		sd["sources"] = []interface{}{}
	}
	return outcome, rec
}

func evalRelationConsistency(p *pkg.Package, manifest map[string]interface{}, pkgIdentity string) (string, map[string]interface{}) {
	rec := map[string]interface{}{}
	sd := map[string]interface{}{}
	sd["package"] = pkgIdentity
	rec["subjectDigests"] = sd

	violations := []interface{}{}

	outcome := "PASS"
	missingClaim := false

	relPath, relDigest := getClaimPath(manifest, "relations")
	if relPath == "" {
		missingClaim = true
	} else {
		data, err := p.ReadRel(relPath)
		if err != nil {
			missingClaim = true
		} else {
			computed := hashutil.H("pap.claims.v1", data)
			if computed != relDigest {
				// mismatch; package integrity fail
			}
			v, err := jcs.Parse(data)
			if err != nil {
				missingClaim = true
			} else {
				rm, _ := v.(map[string]interface{})
				sd["claims"] = []interface{}{map[string]interface{}{"kind": "relations", "digest": relDigest}}

				// parse entities, relations, edges
				entities := []map[string]interface{}{}
				if arr, ok := rm["entities"].([]interface{}); ok {
					for _, e := range arr {
						em, _ := e.(map[string]interface{})
						entities = append(entities, em)
					}
				}
				relations := []map[string]interface{}{}
				if arr, ok := rm["relations"].([]interface{}); ok {
					for _, r := range arr {
						rm2, _ := r.(map[string]interface{})
						relations = append(relations, rm2)
					}
				}
				edges := []map[string]interface{}{}
				if arr, ok := rm["edges"].([]interface{}); ok {
					for _, e := range arr {
						em, _ := e.(map[string]interface{})
						edges = append(edges, em)
					}
				}

				entityIds := map[string]bool{}
				entityKind := map[string]string{}
				// duplicate entity
				seenEntity := map[string]bool{}
				for _, e := range entities {
					id := getStr(e, "id")
					kind := getStr(e, "kind")
					if seenEntity[id] {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.duplicate-entity",
							"subject": id,
							"detail":  "duplicate entity id",
						})
					}
					seenEntity[id] = true
					entityIds[id] = true
					entityKind[id] = kind
				}

				// relation names unique
				relByName := map[string]map[string]interface{}{}
				seenRel := map[string]bool{}
				for _, r := range relations {
					name := getStr(r, "name")
					if seenRel[name] {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.relation-duplicate",
							"subject": name,
							"detail":  "duplicate relation name",
						})
					}
					seenRel[name] = true
					relByName[name] = r
				}

				// every edge relation declared
				for _, e := range edges {
					relName := getStr(e, "relation")
					if _, ok := relByName[relName]; !ok {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.relation-unknown",
							"subject": relName,
							"detail":  "edge references unknown relation",
						})
					}
				}

				// edge endpoints resolve + kind match
				for _, e := range edges {
					fromId := getStr(e, "from")
					toId := getStr(e, "to")
					relName := getStr(e, "relation")
					r, ok := relByName[relName]
					if !ok {
						continue
					}
					if !entityIds[fromId] {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.edge-unknown-entity",
							"subject": fromId,
							"detail":  "edge from entity unknown",
						})
					}
					if !entityIds[toId] {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.edge-unknown-entity",
							"subject": toId,
							"detail":  "edge to entity unknown",
						})
					}
					if entityIds[fromId] && entityIds[toId] {
						rFromKind := getStr(r, "from")
						rToKind := getStr(r, "to")
						if entityKind[fromId] != rFromKind {
							violations = append(violations, map[string]interface{}{
								"code":    "pap.claim.relation-kind-mismatch",
								"subject": getStr(e, "relation"),
								"detail":  "from entity kind mismatch",
							})
						}
						if entityKind[toId] != rToKind {
							violations = append(violations, map[string]interface{}{
								"code":    "pap.claim.relation-kind-mismatch",
								"subject": getStr(e, "relation"),
								"detail":  "to entity kind mismatch",
							})
						}
					}
				}

				// inverse rules
				for _, r := range relations {
					name := getStr(r, "name")
					inv, hasInv := r["inverse"].(string)
					if !hasInv || inv == "" {
						continue
					}
					// S declared
					sr, ok := relByName[inv]
					if !ok {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.inverse-missing",
							"subject": name,
							"detail":  "inverse relation not declared",
						})
						continue
					}
					// S.inverse exactly R
					sInv := getStr(sr, "inverse")
					if sInv != name {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.inverse-not-reciprocal",
							"subject": name,
							"detail":  "inverse not reciprocal",
						})
					}
					// S.from == R.to, S.to == R.from
					if getStr(sr, "from") != getStr(r, "to") || getStr(sr, "to") != getStr(r, "from") {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.inverse-kind-mismatch",
							"subject": name,
							"detail":  "inverse kind mismatch",
						})
					}
				}

				// reciprocal edges
				edgeSet := map[string]bool{}
				for _, e := range edges {
					key := getStr(e, "relation") + "|" + getStr(e, "from") + "|" + getStr(e, "to")
					edgeSet[key] = true
				}
				for _, e := range edges {
					relName := getStr(e, "relation")
					r, ok := relByName[relName]
					if !ok {
						continue
					}
					inv, hasInv := r["inverse"].(string)
					if !hasInv || inv == "" {
						continue
					}
					// reciprocal edge (inv, to, from) must exist
					recKey := inv + "|" + getStr(e, "to") + "|" + getStr(e, "from")
					if !edgeSet[recKey] {
						violations = append(violations, map[string]interface{}{
							"code":    "pap.claim.inverse-missing",
							"subject": getStr(e, "relation"),
							"detail":  "reciprocal edge missing",
						})
					}
				}

				// sort violations by code, subject, detail
				sort.Slice(violations, func(i, j int) bool {
					ci := violations[i].(map[string]interface{})
					cj := violations[j].(map[string]interface{})
					if getStr(ci, "code") != getStr(cj, "code") {
						return getStr(ci, "code") < getStr(cj, "code")
					}
					if getStr(ci, "subject") != getStr(cj, "subject") {
						return getStr(ci, "subject") < getStr(cj, "subject")
					}
					return getStr(ci, "detail") < getStr(cj, "detail")
				})

				if len(violations) > 0 {
					outcome = "FAIL"
				} else {
					outcome = "PASS"
				}

				rec["scope"] = map[string]interface{}{
					"entities": len(entities),
					"edges":    len(edges),
				}
			}
		}
	}

	if missingClaim {
		outcome = "NOT_EVALUATED"
		violations = []interface{}{}
		rec["scope"] = map[string]interface{}{
			"entities": 0,
			"edges":    0,
		}
		sd["claims"] = []interface{}{}
	}

	if _, ok := sd["claims"]; !ok {
		if !missingClaim {
			sd["claims"] = []interface{}{}
		}
	}
	if missingClaim {
		sd["claims"] = []interface{}{}
	}

	rec["outcome"] = outcome
	rec["witnesses"] = []interface{}{map[string]interface{}{
		"type":       "relation-violation-list",
		"violations": violations,
	}}
	rec["diagnostics"] = []interface{}{}
	rec["checker"] = map[string]interface{}{
		"id":                   identity.CheckerID,
		"version":              identity.CheckerVersion,
		"implementationDigest": identity.ImplementationDigest,
	}
	return outcome, rec
}
