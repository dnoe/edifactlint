package conformance

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type corpusLoader struct {
	fsys    fs.FS
	diskDir string
}

func newCorpusLoader(testdataDir string) corpusLoader {
	if strings.TrimSpace(testdataDir) != "" {
		return corpusLoader{fsys: os.DirFS(testdataDir), diskDir: testdataDir}
	}
	sub, err := fs.Sub(EmbeddedTestdata, "testdata")
	if err != nil {
		return corpusLoader{fsys: EmbeddedTestdata}
	}
	return corpusLoader{fsys: sub}
}

func (l corpusLoader) readFile(rel string) ([]byte, error) {
	return fs.ReadFile(l.fsys, filepath.ToSlash(rel))
}

func (l corpusLoader) listFiles(dir, suffix string) ([]string, error) {
	entries, err := fs.ReadDir(l.fsys, filepath.ToSlash(dir))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if suffix == "" || strings.HasSuffix(e.Name(), suffix) {
			out = append(out, filepath.ToSlash(filepath.Join(dir, e.Name())))
		}
	}
	sort.Strings(out)
	return out, nil
}

func (l corpusLoader) writeGolden(rel string, data []byte) error {
	if l.diskDir == "" {
		return nil
	}
	full := filepath.Join(l.diskDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	return os.WriteFile(full, data, 0o644)
}
