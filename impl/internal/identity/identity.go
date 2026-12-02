package identity

import (
	"io/fs"
	"sort"
	"strings"

	implroot "pap-verifier"
	"pap-verifier/internal/closure"
	"pap-verifier/internal/hashutil"
	"pap-verifier/internal/jcs"
)

const CheckerID = "pap.verifier.go"
const CheckerVersion = "0.1.0"

var ImplementationDigest string
var CheckerIdentity string

func init() {
	files := []closure.FileRec{}
	fs.WalkDir(implroot.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := fs.ReadFile(implroot.FS, path)
		if err != nil {
			return nil
		}
		files = append(files, closure.FileRec{Path: path, Bytes: b})
		return nil
	})
	// normalize path separators (already /)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	ImplementationDigest = closure.Digest("checker", CheckerID, CheckerVersion, files, nil)
	obj := map[string]interface{}{
		"id":                   CheckerID,
		"version":              CheckerVersion,
		"implementationDigest": ImplementationDigest,
	}
	canon := jcs.Marshal(obj)
	CheckerIdentity = hashutil.H("pap.checker.identity.v1", canon)
}
