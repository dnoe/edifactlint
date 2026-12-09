package conformance

import (
	"testing"

	"github.com/dnoe/edifactlint/pkg/envelope"
)

func TestEmbeddedFixturesValid(t *testing.T) {
	loader := newCorpusLoader("")
	for _, dir := range []string{"public", "parse", "roundtrip"} {
		files, err := loader.listFiles(dir, ".edi")
		if err != nil {
			t.Fatalf("listFiles(%s): %v", dir, err)
		}
		if len(files) == 0 {
			t.Fatalf("expected fixtures in %s", dir)
		}
		for _, f := range files {
			raw, err := loader.readFile(f)
			if err != nil {
				t.Fatalf("readFile(%s): %v", f, err)
			}
			ic, err := envelope.Parse(raw)
			if err != nil {
				t.Fatalf("Parse(%s): %v", f, err)
			}
			issues := envelope.Validate(ic)
			for _, iss := range issues {
				if iss.Severity == "error" {
					t.Errorf("%s validation error: %s: %s", f, iss.Code, iss.Message)
				}
			}
		}
	}
}
