package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	if code := run([]string{"explain", "CONTRL:37"}, strings.NewReader(""), &out, &errBuf, nil); code != 0 {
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
