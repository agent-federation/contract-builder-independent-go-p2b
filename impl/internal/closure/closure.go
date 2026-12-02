package closure

import (
	"pap-verifier/internal/hashutil"
	"pap-verifier/internal/lf"
	"sort"
)

type FileRec struct {
	Path  string
	Bytes []byte
}
type DepRec struct {
	Name      string
	Version   string
	Integrity string
}

func Digest(kind, id, version string, files []FileRec, deps []DepRec) string {
	// sort files by path
	fs := append([]FileRec(nil), files...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].Path < fs[j].Path })
	ds := append([]DepRec(nil), deps...)
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].Name != ds[j].Name {
			return ds[i].Name < ds[j].Name
		}
		return ds[i].Version < ds[j].Version
	})
	records := [][]byte{}
	// extension record
	records = append(records, hashutil.FrameRecord("extension", [][]byte{
		[]byte(kind), []byte(id), []byte(version),
	}))
	for _, f := range fs {
		norm := lf.LfNormalizeText(f.Bytes)
		records = append(records, hashutil.FrameRecord("file", [][]byte{
			[]byte(f.Path), norm,
		}))
	}
	for _, d := range ds {
		records = append(records, hashutil.FrameRecord("dependency", [][]byte{
			[]byte(d.Name), []byte(d.Version), []byte(d.Integrity),
		}))
	}
	payload := hashutil.FrameRecords(records)
	return hashutil.H("pap.extension.closure.v1", payload)
}
