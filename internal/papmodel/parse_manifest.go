package papmodel

import (
	"fmt"

	"papverify/internal/jsonx"
)

// ParseManifest validates the parsed manifest value against Appendix A and
// the cross-field invariants of §4.4/§4.3.1 and returns the typed view plus
// every issue found (in deterministic order). A non-empty issue list means the
// manifest is invalid; the caller decides the report-level consequence.
func ParseManifest(raw jsonx.Value) (*Manifest, []Issue) {
	var issues []Issue
	root, ok := obj(raw)
	if !ok {
		return nil, []Issue{schemaIssue("manifest is not a JSON object")}
	}
	issues = append(issues, expectMembers("manifest", root,
		"papVersion", "package", "subject", "build", "artifacts", "inputs",
		"sources", "claims", "profile", "checkSpecs", "extensions",
		"requiredFeatures")...)

	m := &Manifest{Raw: raw}

	// papVersion
	if v, has := root.Get("papVersion"); has {
		s, ok2 := str(v)
		if !ok2 || !rePapVersion.MatchString(s) {
			issues = append(issues, schemaIssue("papVersion: expected a canonical major.minor string"))
		} else {
			m.PapVersion = s
		}
	} else {
		issues = append(issues, schemaIssue("papVersion: required field missing"))
	}

	// package
	if v, has := root.Get("package"); has {
		po, ok2 := obj(v)
		if !ok2 {
			issues = append(issues, schemaIssue("package: expected an object"))
		} else {
			issues = append(issues, expectMembers("package", po, "id", "title", "createdAt", "producer")...)
			if s, ok3 := strOf(po, "id"); ok3 == nil {
				m.PackageID = s
			} else {
				issues = append(issues, *ok3)
			}
			if s, ok3 := strOf(po, "title"); ok3 == nil {
				m.PackageTitle = s
			}
			if s, ok3 := strOf(po, "createdAt"); ok3 == nil {
				if _, err := ParsePAPTime(s); err != nil {
					issues = append(issues, schemaIssue("package.createdAt: %v", err))
				}
				m.CreatedAt = s
			} else if ok3 != nil && ok3.Code == errMissing {
				// optional
			} else if ok3 != nil {
				issues = append(issues, *ok3)
			}
			if v, ok3 := po.Get("producer"); ok3 {
				pro, ok4 := obj(v)
				if !ok4 {
					issues = append(issues, schemaIssue("package.producer: expected an object"))
				} else {
					issues = append(issues, expectMembers("package.producer", pro, "name", "version")...)
					if s, e := reqStr(pro, "package.producer", "name"); e != nil {
						issues = append(issues, *e)
					} else {
						m.ProducerName = s
					}
					if s, e := reqStr(pro, "package.producer", "version"); e != nil {
						issues = append(issues, *e)
					} else {
						m.ProducerVer = s
					}
				}
			}
		}
	} else {
		issues = append(issues, schemaIssue("package: required field missing"))
	}

	// subject (optional)
	if v, has := root.Get("subject"); has {
		so, ok2 := obj(v)
		if !ok2 {
			issues = append(issues, schemaIssue("subject: expected an object"))
		} else {
			issues = append(issues, expectMembers("subject", so, "projectId", "revision")...)
			if _, ok3 := so.Get("projectId"); !ok3 {
				issues = append(issues, schemaIssue("subject.projectId: required field missing"))
			}
		}
	}

	// build (optional)
	if v, has := root.Get("build"); has {
		bo, ok2 := obj(v)
		if !ok2 {
			issues = append(issues, schemaIssue("build: expected an object"))
		} else {
			issues = append(issues, expectMembers("build", bo, "engineVersion", "manifestVersion",
				"inputDigest", "normalizedInputDigest", "extensions")...)
			if s, e := optStr(bo, "build", "engineVersion"); e != nil {
				issues = append(issues, *e)
			} else if s != "" {
				m.BuildEngineVersion = s
			}
			if s, e := optStr(bo, "build", "manifestVersion"); e != nil {
				issues = append(issues, *e)
			} else if s != "" {
				m.BuildManifestVersion = s
			}
			if s, e := optDigest(bo, "build.inputDigest"); e != nil {
				issues = append(issues, *e)
			} else if s != "" {
				m.BuildInputDigest = s
			}
			if s, e := optDigest(bo, "build.normalizedInputDigest"); e != nil {
				issues = append(issues, *e)
			} else if s != "" {
				m.BuildNormalizedInputDgt = s
				m.HasBuildNormalizedInput = true
			}
		}
	}

	// artifacts (required, non-empty)
	if v, has := root.Get("artifacts"); has {
		av, ok2 := arr(v)
		if !ok2 {
			issues = append(issues, schemaIssue("artifacts: expected an array"))
		} else {
			if len(av.Items) == 0 {
				issues = append(issues, schemaIssue("artifacts: at least one artifact is required"))
			}
			for i, it := range av.Items {
				ao, ok3 := obj(it)
				if !ok3 {
					issues = append(issues, schemaIssue("artifacts[%d]: expected an object", i))
					continue
				}
				issues = append(issues, expectMembers(fmt.Sprintf("artifacts[%d]", i), ao,
					"id", "path", "mediaType", "bytes", "digest")...)
				e := ArtifactEntry{}
				if s, er := reqStr(ao, fmt.Sprintf("artifacts[%d]", i), "id"); er != nil {
					issues = append(issues, *er)
				} else {
					e.ID = s
				}
				if s, er := reqStr(ao, fmt.Sprintf("artifacts[%d]", i), "path"); er != nil {
					issues = append(issues, *er)
				} else {
					e.Path = s
					validatedPath(&issues, fmt.Sprintf("artifacts[%d].path", i), s, "artifacts/")
				}
				if s, er := reqStr(ao, fmt.Sprintf("artifacts[%d]", i), "mediaType"); er != nil {
					issues = append(issues, *er)
				} else {
					e.MediaType = s
				}
				if n, er := reqInt(ao, fmt.Sprintf("artifacts[%d]", i), "bytes"); er != nil {
					issues = append(issues, *er)
				} else if n < 0 {
					issues = append(issues, schemaIssue("artifacts[%d].bytes: negative", i))
				} else {
					e.Bytes = n
				}
				if s, er := reqDigest(ao, fmt.Sprintf("artifacts[%d].digest", i)); er != nil {
					issues = append(issues, *er)
				} else {
					e.Digest = s
				}
				m.Artifacts = append(m.Artifacts, e)
			}
		}
	} else {
		issues = append(issues, schemaIssue("artifacts: required field missing"))
	}

	// inputs (optional)
	if v, has := root.Get("inputs"); has {
		iv, ok2 := arr(v)
		if !ok2 {
			issues = append(issues, schemaIssue("inputs: expected an array"))
		} else {
			for i, it := range iv.Items {
				io, ok3 := obj(it)
				if !ok3 {
					issues = append(issues, schemaIssue("inputs[%d]: expected an object", i))
					continue
				}
				issues = append(issues, expectMembers(fmt.Sprintf("inputs[%d]", i), io,
					"id", "path", "mediaType", "digest", "normalization")...)
				e := InputEntry{}
				if s, er := reqStr(io, fmt.Sprintf("inputs[%d]", i), "id"); er != nil {
					issues = append(issues, *er)
				} else {
					e.ID = s
				}
				if s, er := reqStr(io, fmt.Sprintf("inputs[%d]", i), "path"); er != nil {
					issues = append(issues, *er)
				} else {
					e.Path = s
					validatedPath(&issues, fmt.Sprintf("inputs[%d].path", i), s, "inputs/")
				}
				if s, er := reqStr(io, fmt.Sprintf("inputs[%d]", i), "mediaType"); er != nil {
					issues = append(issues, *er)
				} else {
					e.MediaType = s
				}
				if s, er := reqDigest(io, fmt.Sprintf("inputs[%d].digest", i)); er != nil {
					issues = append(issues, *er)
				} else {
					e.Digest = s
				}
				if s, er := reqStr(io, fmt.Sprintf("inputs[%d]", i), "normalization"); er != nil {
					issues = append(issues, *er)
				} else if s != "lf" && s != "none" {
					issues = append(issues, schemaIssue("inputs[%d].normalization: must be \"lf\" or \"none\"", i))
				} else {
					e.Normalization = s
				}
				m.Inputs = append(m.Inputs, e)
			}
		}
	}

	// sources (optional)
	if v, has := root.Get("sources"); has {
		sv, ok2 := arr(v)
		if !ok2 {
			issues = append(issues, schemaIssue("sources: expected an array"))
		} else {
			for i, it := range sv.Items {
				so, ok3 := obj(it)
				if !ok3 {
					issues = append(issues, schemaIssue("sources[%d]: expected an object", i))
					continue
				}
				issues = append(issues, expectMembers(fmt.Sprintf("sources[%d]", i), so,
					"id", "path", "mediaType", "digest", "acquiredAt", "acquisition")...)
				e := SourceEntry{}
				if s, er := reqStr(so, fmt.Sprintf("sources[%d]", i), "id"); er != nil {
					issues = append(issues, *er)
				} else {
					e.ID = s
				}
				if s, ok4 := strOf(so, "path"); ok4 == nil {
					e.Path = s
					e.HasPath = true
					validatedPath(&issues, fmt.Sprintf("sources[%d].path", i), s, "sources/")
				} else if ok4 != nil && ok4.Code == errMissing {
					// referenced-only source: path is optional
				} else if ok4 != nil {
					issues = append(issues, *ok4)
				}
				if s, er := reqStr(so, fmt.Sprintf("sources[%d]", i), "mediaType"); er != nil {
					issues = append(issues, *er)
				} else {
					e.MediaType = s
				}
				if s, er := reqDigest(so, fmt.Sprintf("sources[%d].digest", i)); er != nil {
					issues = append(issues, *er)
				} else {
					e.Digest = s
				}
				if s, ok4 := strOf(so, "acquiredAt"); ok4 == nil {
					if _, err := ParsePAPTime(s); err != nil {
						issues = append(issues, schemaIssue("sources[%d].acquiredAt: %v", i, err))
					}
				} else if ok4 != nil && ok4.Code != errMissing {
					issues = append(issues, *ok4)
				}
				if v, ok4 := so.Get("acquisition"); ok4 {
					ao, ok5 := obj(v)
					if !ok5 {
						issues = append(issues, schemaIssue("sources[%d].acquisition: expected an object", i))
					} else {
						issues = append(issues, expectMembers(fmt.Sprintf("sources[%d].acquisition", i), ao,
							"method", "uri", "revision")...)
						if _, ok6 := ao.Get("method"); !ok6 {
							issues = append(issues, schemaIssue("sources[%d].acquisition.method: required field missing", i))
						}
					}
				}
				m.Sources = append(m.Sources, e)
			}
		}
	}

	// claims (optional object with four fixed keys)
	if v, has := root.Get("claims"); has {
		co, ok2 := obj(v)
		if !ok2 {
			issues = append(issues, schemaIssue("claims: expected an object"))
		} else {
			issues = append(issues, expectMembers("claims", co, "provenance", "relations", "producerReport", "reviews")...)
			for _, kind := range []string{"provenance", "relations", "producerReport", "reviews"} {
				cv, ok3 := co.Get(kind)
				if !ok3 {
					continue
				}
				kio, ok4 := obj(cv)
				if !ok4 {
					issues = append(issues, schemaIssue("claims.%s: expected an object", kind))
					continue
				}
				issues = append(issues, expectMembers(fmt.Sprintf("claims.%s", kind), kio, "path", "digest")...)
				ref := ClaimRef{Kind: kind}
				if s, er := reqStr(kio, fmt.Sprintf("claims.%s", kind), "path"); er != nil {
					issues = append(issues, *er)
				} else {
					ref.Path = s
					validatedPath(&issues, fmt.Sprintf("claims.%s.path", kind), s, "claims/")
				}
				if s, er := reqDigest(kio, fmt.Sprintf("claims.%s.digest", kind)); er != nil {
					issues = append(issues, *er)
				} else {
					ref.Digest = s
				}
				m.Claims = append(m.Claims, ref)
			}
		}
	}

	// profile (optional)
	if v, has := root.Get("profile"); has {
		po, ok2 := obj(v)
		if !ok2 {
			issues = append(issues, schemaIssue("profile: expected an object"))
		} else {
			issues = append(issues, expectMembers("profile", po, "id", "version", "closureDigest")...)
			if s, e := reqStr(po, "profile", "id"); e != nil {
				issues = append(issues, *e)
			} else {
				m.ProfileID = s
			}
			if s, e := reqStr(po, "profile", "version"); e != nil {
				issues = append(issues, *e)
			} else {
				m.ProfileVersion = s
			}
			if s, e := optDigest(po, "profile.closureDigest"); e != nil {
				issues = append(issues, *e)
			} else {
				m.ProfileClosureDigest = s
			}
		}
	}

	// checkSpecs (required, non-empty)
	if v, has := root.Get("checkSpecs"); has {
		cv, ok2 := arr(v)
		if !ok2 {
			issues = append(issues, schemaIssue("checkSpecs: expected an array"))
		} else {
			if len(cv.Items) == 0 {
				issues = append(issues, schemaIssue("checkSpecs: at least one check specification is required"))
			}
			for i, it := range cv.Items {
				cso, ok3 := obj(it)
				if !ok3 {
					issues = append(issues, schemaIssue("checkSpecs[%d]: expected an object", i))
					continue
				}
				issues = append(issues, expectMembers(fmt.Sprintf("checkSpecs[%d]", i), cso, "id", "version", "required")...)
				cs := CheckSpec{Required: true}
				if s, er := reqStr(cso, fmt.Sprintf("checkSpecs[%d]", i), "id"); er != nil {
					issues = append(issues, *er)
				} else if !reCheckID.MatchString(s) {
					issues = append(issues, schemaIssue("checkSpecs[%d].id: invalid check id", i))
				} else {
					cs.ID = s
				}
				if s, er := reqStr(cso, fmt.Sprintf("checkSpecs[%d]", i), "version"); er != nil {
					issues = append(issues, *er)
				} else if !reVersionNum.MatchString(s) {
					issues = append(issues, schemaIssue("checkSpecs[%d].version: invalid version", i))
				} else {
					cs.Version = s
				}
				if b, ok4 := cso.Get("required"); ok4 {
					bv, ok5 := boolean(b)
					if !ok5 {
						issues = append(issues, schemaIssue("checkSpecs[%d].required: expected a boolean", i))
					} else {
						cs.Required = bv
					}
				}
				// version MUST equal the id suffix (§4.4.3)
				if cs.ID != "" && cs.Version != "" {
					if suf, ok5 := CheckIDVersionSuffix(cs.ID); ok5 && suf != cs.Version {
						issues = append(issues, schemaIssue(
							"checkSpecs[%d]: version %q does not equal the id suffix %q", i, cs.Version, suf))
					}
				}
				m.CheckSpecs = append(m.CheckSpecs, cs)
			}
		}
	} else {
		issues = append(issues, schemaIssue("checkSpecs: required field missing"))
	}

	// extensions (optional)
	if v, has := root.Get("extensions"); has {
		eo, ok2 := obj(v)
		if !ok2 {
			issues = append(issues, schemaIssue("extensions: expected an object"))
		} else {
			for _, k := range eo.Keys {
				if !reExtName.MatchString(k) {
					issues = append(issues, schemaIssue("extensions: key %q is not a reverse-DNS name", k))
				}
				vo, ok3 := obj(eo.Vals[indexOf(eo, k)])
				if !ok3 {
					issues = append(issues, schemaIssue("extensions.%s: expected an object", k))
					continue
				}
				issues = append(issues, expectMembers(fmt.Sprintf("extensions.%s", k), vo, "version", "critical", "data")...)
				ext := Extension{Name: k}
				if s, er := reqStr(vo, fmt.Sprintf("extensions.%s", k), "version"); er != nil {
					issues = append(issues, *er)
				} else {
					ext.Version = s
				}
				if b, ok4 := vo.Get("critical"); ok4 {
					bv, ok5 := boolean(b)
					if !ok5 {
						issues = append(issues, schemaIssue("extensions.%s.critical: expected a boolean", k))
					} else {
						ext.Critical = bv
					}
				} else {
					issues = append(issues, schemaIssue("extensions.%s.critical: required field missing", k))
				}
				m.Extensions = append(m.Extensions, ext)
			}
		}
	}

	// requiredFeatures (optional)
	if v, has := root.Get("requiredFeatures"); has {
		fv, ok2 := arr(v)
		if !ok2 {
			issues = append(issues, schemaIssue("requiredFeatures: expected an array"))
		} else {
			seen := map[string]bool{}
			for i, it := range fv.Items {
				s, ok3 := str(it)
				if !ok3 {
					issues = append(issues, schemaIssue("requiredFeatures[%d]: expected a string", i))
					continue
				}
				if !reFeature.MatchString(s) {
					issues = append(issues, schemaIssue("requiredFeatures[%d]: invalid feature id %q", i, s))
					continue
				}
				if seen[s] {
					issues = append(issues, schemaIssue("requiredFeatures[%d]: duplicate feature %q", i, s))
				}
				seen[s] = true
				m.RequiredFeatures = append(m.RequiredFeatures, s)
			}
		}
	}

	issues = append(issues, crossFieldIssues(m)...)
	return m, issues
}

func indexOf(o *jsonx.Object, key string) int {
	for i, k := range o.Keys {
		if k == key {
			return i
		}
	}
	return -1
}

// crossFieldIssues enforces the invariants JSON Schema cannot express
// (Appendix A closing paragraph): unique ids, unique declared payload paths
// (as one set, with case folding), unique claim paths, unique check ids, and
// no manifest self-declaration.
func crossFieldIssues(m *Manifest) []Issue {
	var issues []Issue

	// unique ids per class
	for class, ids := range map[string][]string{
		"artifact": idList(len(m.Artifacts), func(i int) string { return m.Artifacts[i].ID }),
		"source":   idList(len(m.Sources), func(i int) string { return m.Sources[i].ID }),
		"input":    idList(len(m.Inputs), func(i int) string { return m.Inputs[i].ID }),
	} {
		seen := map[string]bool{}
		for _, id := range ids {
			if id == "" {
				continue
			}
			if seen[id] {
				issues = append(issues, Issue{Code: "pap.package.duplicate-id",
					Detail: fmt.Sprintf("duplicate %s id %q", class, id)})
			}
			seen[id] = true
		}
	}

	// declared payload paths as one set, with case folding (§4.3.1)
	type pe struct{ path, class string }
	var paths []pe
	for _, a := range m.Artifacts {
		paths = append(paths, pe{a.Path, "artifact"})
	}
	for _, s := range m.Sources {
		if s.HasPath {
			paths = append(paths, pe{s.Path, "source"})
		}
	}
	for _, in := range m.Inputs {
		paths = append(paths, pe{in.Path, "input"})
	}
	for _, c := range m.Claims {
		paths = append(paths, pe{c.Path, "claim"})
	}
	seen := map[string]string{}
	folded := map[string]string{}
	for _, p := range paths {
		if p.path == "" {
			continue
		}
		if prev, ok := seen[p.path]; ok {
			issues = append(issues, Issue{Code: "pap.package.path-duplicate",
				Detail: fmt.Sprintf("path %q declared as both %s and %s", p.path, prev, p.class)})
		}
		seen[p.path] = p.class
		low := toLowerASCII(p.path)
		if prev, ok := folded[low]; ok && prev != p.path {
			issues = append(issues, Issue{Code: "pap.package.path-duplicate",
				Detail: fmt.Sprintf("paths %q and %q differ only by case", prev, p.path)})
		}
		if _, ok := folded[low]; !ok {
			folded[low] = p.path
		}
	}

	// the manifest must not declare itself (§4.3.3)
	for _, p := range paths {
		if p.path == "assurance-package.json" {
			issues = append(issues, Issue{Code: "pap.package.manifest-self-reference",
				Detail: "the manifest declares itself as a payload"})
		}
	}

	// unique check ids
	cseen := map[string]bool{}
	for _, cs := range m.CheckSpecs {
		if cs.ID == "" {
			continue
		}
		if cseen[cs.ID] {
			issues = append(issues, Issue{Code: "pap.package.duplicate-id",
				Detail: fmt.Sprintf("duplicate check specification %q", cs.ID)})
		}
		cseen[cs.ID] = true
	}
	return issues
}

func idList(n int, get func(int) string) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, get(i))
	}
	return out
}

func toLowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// ---- small accessors that produce schema issues --------------------------

const errMissing = "field-missing"

func reqStr(o *jsonx.Object, where, key string) (string, *Issue) {
	v, has := o.Get(key)
	if !has {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s.%s: required field missing", where, key)}
	}
	s, ok := str(v)
	if !ok {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s.%s: expected a string", where, key)}
	}
	if s == "" {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s.%s: must not be empty", where, key)}
	}
	return s, nil
}

// strOf returns (value, nil-issue) on success; ("" , nil) means absent;
// ("", issue) means a type error.
func strOf(o *jsonx.Object, key string) (string, *Issue) {
	v, has := o.Get(key)
	if !has {
		return "", &Issue{Code: errMissing, Detail: ""}
	}
	s, ok := str(v)
	if !ok {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s: expected a string", key)}
	}
	return s, nil
}

func optStr(o *jsonx.Object, where, key string) (string, *Issue) {
	v, has := o.Get(key)
	if !has {
		return "", nil
	}
	s, ok := str(v)
	if !ok {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s.%s: expected a string", where, key)}
	}
	if s == "" {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s.%s: must not be empty", where, key)}
	}
	return s, nil
}

func reqInt(o *jsonx.Object, where, key string) (int64, *Issue) {
	v, has := o.Get(key)
	if !has {
		return 0, &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s.%s: required field missing", where, key)}
	}
	n, ok := integer(v)
	if !ok {
		return 0, &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s.%s: expected an integer", where, key)}
	}
	return n, nil
}

func reqDigest(o *jsonx.Object, where string) (string, *Issue) {
	v, has := o.Get("digest")
	if !has {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s: required field missing", where)}
	}
	s, ok := str(v)
	if !ok {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s: expected a string", where)}
	}
	if !isDigest(s) {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s: digest must be sha256:<64 lowercase hex>", where)}
	}
	return s, nil
}

func optDigest(o *jsonx.Object, where string) (string, *Issue) {
	// where is like "build.inputDigest"; the final component is the key.
	i := len(where)
	for i > 0 && where[i-1] != '.' {
		i--
	}
	key := where[i:]
	v, has := o.Get(key)
	if !has {
		return "", nil
	}
	s, ok := str(v)
	if !ok {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s: expected a string", where)}
	}
	if !isDigest(s) {
		return "", &Issue{Code: "pap.package.schema", Detail: fmt.Sprintf("%s: digest must be sha256:<64 lowercase hex>", where)}
	}
	return s, nil
}
