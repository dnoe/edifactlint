package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIExitCodesAndSubcommands(t *testing.T) {
	validEDI := "UNA:+.? 'UNB+UNOC:3+A+B+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNZ+1+1'"

	var out, errBuf bytes.Buffer
	if code := run([]string{"check"}, strings.NewReader(validEDI), &out, &errBuf, nil); code != 0 {
		t.Fatalf("check expected 0, got %d (%s)", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	badEDI := "UNB+UNOA:1+A+B+261209:1200+1'UNH+1+ORDERS:D:96A:UN'FTX+AAI+++bad'UNT+9+1'UNZ+1+1'"
	if code := run([]string{"check", "--json"}, strings.NewReader(badEDI), &out, &errBuf, nil); code != 1 {
		t.Fatalf("check bad expected 1, got %d", code)
	}
	if !strings.Contains(out.String(), "ERR_CHARSET_VIOLATION") {
		t.Fatalf("expected ERR_CHARSET_VIOLATION in %s", out.String())
	}

	out.Reset()
	if code := run([]string{"explain", "CONTRL:21"}, strings.NewReader(""), &out, &errBuf, nil); code != 0 {
		t.Fatalf("explain expected 0, got %d", code)
	}
	if !strings.Contains(out.String(), "UNOA") {
		t.Fatalf("unexpected explain output: %s", out.String())
	}

	out.Reset()
	if code := run([]string{"fmt"}, strings.NewReader(validEDI), &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), "\n") {
		t.Fatalf("fmt expected multiline 0, got %d %q", code, out.String())
	}

	out.Reset()
	if code := run([]string{"redact"}, strings.NewReader(validEDI), &out, &errBuf, nil); code != 0 {
		t.Fatalf("redact expected 0, got %d", code)
	}
}

func TestCLIParseAPIBridgeAndMCP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/parse" && r.Header.Get("Authorization") == "Bearer edf_test_123" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"messages":[]}`))
			return
		}
		http.Error(w, `{"error_code":"ERR_UNAUTHORIZED"}`, http.StatusUnauthorized)
	}))
	defer ts.Close()

	t.Setenv("EDIFACTHOOK_API_KEY", "")
	var out, errBuf bytes.Buffer
	if code := run([]string{"parse", "--api", "--endpoint", ts.URL}, strings.NewReader("UNB+..."), &out, &errBuf, ts.Client()); code != 3 {
		t.Fatalf("expected exit 3 without API key, got %d", code)
	}

	t.Setenv("EDIFACTHOOK_API_KEY", "edf_test_123")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"parse", "--api", "--endpoint", ts.URL}, strings.NewReader("UNA:+.? 'UNB..."), &out, &errBuf, ts.Client()); code != 0 {
		t.Fatalf("expected exit 0 with API key, got %d (%s)", code, errBuf.String())
	}

	// MCP initialize + tools/list + edifact_check
	mcpIn := `{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"edifact_check","arguments":{"payload":"UNB+UNOC:3+A+B+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+P1+9'UNT+3+1'UNZ+1+1'"}}}` + "\n"
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mcp"}, strings.NewReader(mcpIn), &out, &errBuf, ts.Client()); code != 0 {
		t.Fatalf("mcp expected 0, got %d (%s)", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 MCP responses (notification suppressed), got %d:\n%s", len(lines), out.String())
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &resp); err != nil {
		t.Fatalf("unmarshal MCP tool response: %v", err)
	}
}

func TestNIT848InterspersedFlagsAndBoundedFileRead(t *testing.T) {
	dir := t.TempDir()
	validEDI := "UNA:+.? 'UNB+UNOC:3+A+B+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNZ+1+1'"
	inPath := filepath.Join(dir, "in.edi")
	if err := os.WriteFile(inPath, []byte(validEDI), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "gen.json")
	if err := os.WriteFile(jsonPath, []byte(`{"messages":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// Trailing --json on check
	if code := run([]string{"check", inPath, "--json"}, nil, &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("check trailing --json failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Trailing --single-line on fmt
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fmt", inPath, "--single-line"}, nil, &out, &errBuf, nil); code != 0 || strings.Contains(out.String(), "\n") {
		t.Fatalf("fmt trailing --single-line failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Trailing -o on redact
	redactOut := filepath.Join(dir, "safe.edi")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", inPath, "-o", redactOut}, nil, &out, &errBuf, nil); code != 0 {
		t.Fatalf("redact trailing -o failed: code=%d err=%q", code, errBuf.String())
	}
	if _, err := os.Stat(redactOut); err != nil {
		t.Fatalf("expected redacted output file %s to exist: %v", redactOut, err)
	}

	// Extra positional arg returns exit code 2
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", inPath, jsonPath}, nil, &out, &errBuf, nil); code != 2 {
		t.Fatalf("expected exit 2 on extra positional argument, got %d", code)
	}

	// Trailing --api --ack contrl --ack-detail extended on parse and trailing --api on generate
	var gotParseQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/parse" {
			gotParseQuery = r.URL.RawQuery
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	t.Setenv("EDIFACTHOOK_API_KEY", "edf_test_123")

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"parse", inPath, "--api", "--ack", "contrl", "--ack-detail", "extended", "--endpoint", ts.URL}, nil, &out, &errBuf, ts.Client()); code != 0 {
		t.Fatalf("parse trailing flags failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(gotParseQuery, "ack_detail=extended") {
		t.Fatalf("expected ack_detail=extended in query, got %q", gotParseQuery)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"generate", jsonPath, "--api", "--endpoint", ts.URL}, nil, &out, &errBuf, ts.Client()); code != 0 {
		t.Fatalf("generate trailing --api failed: code=%d err=%q", code, errBuf.String())
	}

	// Explain GTIN-13
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"explain", "4006381333931", "--json"}, nil, &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), `"gs1_gtin_gln"`) {
		t.Fatalf("explain GTIN-13 trailing --json failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Oversized file (>20 MiB) rejected before loading into RAM
	bigPath := filepath.Join(dir, "huge.edi")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((20 << 20) + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", bigPath}, nil, &out, &errBuf, nil); code != 1 {
		t.Fatalf("expected exit 1 on oversized file, got %d (%s)", code, errBuf.String())
	}
}
