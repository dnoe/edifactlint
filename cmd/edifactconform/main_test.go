package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEdifactConformVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected 0, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "edifactconform") {
		t.Fatalf("unexpected version output: %s", out.String())
	}
}
