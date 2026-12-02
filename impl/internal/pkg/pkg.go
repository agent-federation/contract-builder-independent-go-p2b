package pkg

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"pap-verifier/internal/hashutil"
	"pap-verifier/internal/jcs"
)

type Package struct {
	Root         string
	ManifestRaw  []byte
	Manifest     map[string]interface{}
	Files        map[string][]byte // relative path -> bytes
	AllFiles     []string
}

func Load(root string) (*Package, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(realRoot)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("not directory")
	}
	p := &Package{Root: realRoot, Files: map[string][]byte{}}
	// read manifest
	manifestPath := filepath.Join(realRoot, "assurance-package.json")
	b, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	p.ManifestRaw = b
	v, err := jcs.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("manifest parse: %w", err)
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("manifest not object")
	}
	p.Manifest = m
	// collect all files
	filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(realRoot, path)
		rel = filepath.ToSlash(rel)
		p.AllFiles = append(p.AllFiles, rel)
		return nil
	})
	return p, nil
}

func (p *Package) ReadRel(rel string) ([]byte, error) {
	// safety
	if strings.Contains(rel, "..") {
		return nil, fmt.Errorf("unsafe path")
	}
	if filepath.IsAbs(rel) {
		return nil, fmt.Errorf("abs path")
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean != rel {
		return nil, fmt.Errorf("path not clean")
	}
	full := filepath.Join(p.Root, filepath.FromSlash(rel))
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	p.Files[rel] = data
	return data, nil
}

func (p *Package) PackageIdentity() string {
	canon := jcs.Marshal(p.Manifest)
	return hashutil.H("pap.package.v1", canon)
}

func sha256Domain(domain string, octets []byte) string {
	// local to avoid import cycle? use hashutil via import
	return "" // placeholder
}
