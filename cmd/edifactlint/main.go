package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/edifactlint/pkg/envelope"
)

var (
	version = "0.2.4"
	commit  = "dev"
)

func resolvedVersion() string {
	if commit == "dev" {
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			return strings.TrimPrefix(info.Main.Version, "v")
		}
	}
	return version
}

const (
	defaultAPIEndpoint = "https://api.edifacthook.dev"
	maxCLIInputBytes   = 20 << 20
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, &http.Client{Timeout: 30 * time.Second}))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "edifactlint %s (%s)\n", resolvedVersion(), commit)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "check":
		return cmdCheck(args[1:], stdin, stdout, stderr)
	case "fmt":
		return cmdFmt(args[1:], stdin, stdout, stderr)
	case "tree":
		return cmdTree(args[1:], stdin, stdout, stderr)
	case "explain":
		return cmdExplain(args[1:], stdout, stderr)
	case "redact":
		return cmdRedact(args[1:], stdin, stdout, stderr)
	case "parse":
		return cmdParse(args[1:], stdin, stdout, stderr, httpClient)
	case "generate":
		return cmdGenerate(args[1:], stdin, stdout, stderr, httpClient)
	case "mcp":
		return cmdMCP(args[1:], stdin, stdout, stderr, httpClient)
	default:
		fmt.Fprintf(stderr, "edifactlint: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `edifactlint — Zero-dependency UN/EDIFACT validator, tree inspector, redactor & MCP server

Usage:
  edifactlint check [--json] [file]
  edifactlint fmt [--single-line] [-o out] [file]
  edifactlint tree [file]
  edifactlint explain [--json] <query>
  edifactlint redact [--keep TAGS] [-o out] [file]
  edifactlint parse --api [--ack contrl|aperak|none] [--ack-detail standard|extended] [--format domain|dcsa] [--strict] [--endpoint URL] [--spend-cap USD] [file]
  edifactlint generate --api [--endpoint URL] [--spend-cap USD] [file.json]
  edifactlint mcp
  edifactlint version

Exit codes:
  0  Valid / success
  1  Structural, count, charset, check-digit, CPS DAG, or stowage error
  2  CLI usage, I/O error, or ERR_HEALTHCARE_PROHIBITED
  3  API spend cap reached (429) or invalid/missing API key (401)`)
}

func parseInterspersed(fs *flag.FlagSet, args []string) error {
	var flagArgs, posArgs []string
	sawDoubleDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			sawDoubleDash = true
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			name := strings.TrimPrefix(a[1:], "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flagArgs = append(flagArgs, a)
				continue
			}
			flagArgs = append(flagArgs, a)
			if f := fs.Lookup(name); f != nil {
				if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
					if i+1 < len(args) {
						i++
						flagArgs = append(flagArgs, args[i])
					}
				}
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	reordered := make([]string, 0, len(flagArgs)+len(posArgs)+1)
	reordered = append(reordered, flagArgs...)
	if sawDoubleDash {
		reordered = append(reordered, "--")
	}
	reordered = append(reordered, posArgs...)
	return fs.Parse(reordered)
}

func readInput(args []string, stdin io.Reader) ([]byte, error) {
	if len(args) > 1 {
		return nil, fmt.Errorf("unexpected extra argument %q (expected at most one input file)", args[1])
	}
	if len(args) == 0 || args[0] == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, maxCLIInputBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxCLIInputBytes {
			return nil, fmt.Errorf("%w: stdin input exceeds %d bytes", envelope.ErrLimitsExceeded, maxCLIInputBytes)
		}
		return data, nil
	}
	f, err := os.Open(args[0])
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil && info.Mode().IsRegular() && info.Size() > maxCLIInputBytes {
		return nil, fmt.Errorf("%w: file size %d exceeds %d bytes", envelope.ErrLimitsExceeded, info.Size(), maxCLIInputBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCLIInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCLIInputBytes {
		return nil, fmt.Errorf("%w: file size exceeds %d bytes", envelope.ErrLimitsExceeded, maxCLIInputBytes)
	}
	return data, nil
}

func writeOutput(outPath string, data []byte, stdout io.Writer) error {
	if outPath == "" || outPath == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(outPath, data, 0o644)
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON diagnostics")
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		if errors.Is(err, envelope.ErrLimitsExceeded) {
			if *jsonOut {
				_ = json.NewEncoder(stdout).Encode(map[string]any{
					"ok":    false,
					"error": err.Error(),
				})
			} else {
				fmt.Fprintf(stderr, "FAIL: %v\n", err)
			}
			return 1
		}
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	ics, err := envelope.ParseAll(raw)
	if err != nil {
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"ok":    false,
				"error": err.Error(),
			})
		} else {
			fmt.Fprintf(stderr, "FAIL: %v\n", err)
		}
		return 1
	}

	allIssues := make([]envelope.Issue, 0)
	msgCount := 0
	grpCount := 0
	for _, ic := range ics {
		allIssues = append(allIssues, envelope.Validate(ic)...)
		grpCount += len(ic.Groups)
		msgCount += len(ic.AllMessages())
	}

	hasErr := false
	for _, iss := range allIssues {
		if iss.Severity == "error" {
			hasErr = true
			break
		}
	}

	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"ok":           !hasErr,
			"delimiters":   ics[0].Delimiters,
			"interchanges": len(ics),
			"groups":       grpCount,
			"messages":     msgCount,
			"issues":       allIssues,
		})
	} else {
		d := ics[0].Delimiters
		fmt.Fprintf(stdout, "UNA=%v syntax=%s:%s comp=%q elem=%q dec=%q rel=%q seg=%q interchanges=%d groups=%d messages=%d bytes=%d\n",
			d.HasUNA, ics[0].SyntaxID, ics[0].SyntaxVer, d.CompSep, d.ElemSep, d.DecMark, d.RelChar, d.SegTerm, len(ics), grpCount, msgCount, len(raw))
		if len(allIssues) == 0 {
			fmt.Fprintln(stdout, "OK: valid EDIFACT interchange")
		} else {
			for _, iss := range allIssues {
				fmt.Fprintf(stdout, "[%s] %s (seg=%s#%d): %s\n", strings.ToUpper(iss.Severity), iss.Code, iss.SegmentTag, iss.SegmentPos, iss.Message)
			}
		}
	}
	if hasErr {
		return 1
	}
	return 0
}

func cmdFmt(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fmt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	single := fs.Bool("single-line", false, "emit single-line EDIFACT stream without newlines")
	outPath := fs.String("o", "", "output file path")
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		if errors.Is(err, envelope.ErrLimitsExceeded) {
			fmt.Fprintf(stderr, "format error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	formatted, err := envelope.Format(raw, *single)
	if err != nil {
		fmt.Fprintf(stderr, "format error: %v\n", err)
		return 1
	}
	if err := writeOutput(*outPath, formatted, stdout); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	return 0
}

func cmdTree(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tree", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		if errors.Is(err, envelope.ErrLimitsExceeded) {
			fmt.Fprintf(stderr, "parse error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	ics, err := envelope.ParseAll(raw)
	if err != nil {
		fmt.Fprintf(stderr, "parse error: %v\n", err)
		return 1
	}
	hasErr := false
	rendered := 0
	for _, ic := range ics {
		issues := envelope.Validate(ic)
		for _, iss := range issues {
			if iss.Severity == "error" {
				hasErr = true
			}
		}
		msgs := ic.AllMessages()
		for i := range msgs {
			msg := msgs[i]
			switch msg.MsgType {
			case "DESADV":
				tree := envelope.BuildCPSTree(&msg)
				fmt.Fprint(stdout, envelope.RenderCPSTreeASCII(&msg, tree))
				rendered++
			case "BAPLIE":
				fmt.Fprint(stdout, envelope.RenderBAPLIEASCII(&msg))
				rendered++
			}
		}
		for _, iss := range issues {
			if iss.Severity == "error" || iss.Severity == "warning" {
				fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(iss.Severity), iss.Code, iss.Message)
			}
		}
	}
	if rendered == 0 {
		fmt.Fprintln(stdout, "No DESADV (CPS) or BAPLIE (LOC+147) messages found in interchange.")
	}
	if hasErr {
		return 1
	}
	return 0
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: edifactlint explain [--json] <CONTRL:code | ISO6346 | SSCC18 | charset | segment>")
		return 2
	}
	query := strings.Join(fs.Args(), " ")
	res, ok := envelope.Explain(query)
	if !ok {
		fmt.Fprintf(stderr, "no EDIFACT dictionary entry for %q\n", query)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "%s\n%s\n", res.Title, res.Description)
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keep := fs.String("keep", "", "comma-separated uppercase segment tags to keep unredacted")
	outPath := fs.String("o", "", "output file path")
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		if errors.Is(err, envelope.ErrLimitsExceeded) {
			fmt.Fprintf(stderr, "redact error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	opts := envelope.RedactOptions{KeepSegments: parseKeepList(*keep)}
	redacted, err := envelope.RedactWithOptions(raw, opts)
	if err != nil {
		fmt.Fprintf(stderr, "redact error: %v\n", err)
		return 1
	}
	if err := writeOutput(*outPath, redacted, stdout); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	return 0
}

func parseKeepList(s string) map[string]bool {
	m := make(map[string]bool)
	for _, part := range strings.Split(s, ",") {
		p := strings.ToUpper(strings.TrimSpace(part))
		if p != "" {
			m[p] = true
		}
	}
	return m
}

func apiEndpoint(flagVal string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("EDIFACTHOOK_API_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return defaultAPIEndpoint
}

func validateAPIEndpoint(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid API endpoint %q", raw)
	}
	host := u.Hostname()
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback) {
		return "", fmt.Errorf("refusing to send API key over insecure scheme %q (use https://)", u.Scheme)
	}
	return u.String(), nil
}

func cmdParse(args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "call hosted edifacthook API")
	ackType := fs.String("ack", "contrl", "acknowledgment type (contrl, aperak, none)")
	ackDetail := fs.String("ack-detail", "", "acknowledgment detail level (standard, extended)")
	format := fs.String("format", "domain", "output format (domain, dcsa)")
	strict := fs.Bool("strict", false, "strict validation mode")
	endpoint := fs.String("endpoint", "", "API base URL (overrides EDIFACTHOOK_API_URL)")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header value")
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "edifactlint parse requires --api (use `edifactlint check` for offline validation)")
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("EDIFACTHOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "EDIFACTHOOK_API_KEY is not set; get a free 100-unit/mo sandbox key at https://edifacthook.dev")
		return 3
	}
	base, err := validateAPIEndpoint(apiEndpoint(*endpoint))
	if err != nil {
		fmt.Fprintf(stderr, "endpoint error: %v\n", err)
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		if errors.Is(err, envelope.ErrLimitsExceeded) {
			fmt.Fprintf(stderr, "parse error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}

	q := url.Values{}
	if *ackType != "" {
		q.Set("ack", *ackType)
	}
	if strings.TrimSpace(*ackDetail) != "" {
		q.Set("ack_detail", strings.TrimSpace(*ackDetail))
	}
	if *format != "" {
		q.Set("format", *format)
	}
	if *strict {
		q.Set("strict", "true")
	}
	reqURL := base + "/v1/parse?" + q.Encode()
	return callHostedAPI(reqURL, "text/plain; charset=utf-8", raw, apiKey, *spendCap, stdout, stderr, httpClient)
}

func cmdGenerate(args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "call hosted edifacthook API")
	endpoint := fs.String("endpoint", "", "API base URL (overrides EDIFACTHOOK_API_URL)")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header value")
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "edifactlint generate requires --api")
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("EDIFACTHOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "EDIFACTHOOK_API_KEY is not set; get a free 100-unit/mo sandbox key at https://edifacthook.dev")
		return 3
	}
	base, err := validateAPIEndpoint(apiEndpoint(*endpoint))
	if err != nil {
		fmt.Fprintf(stderr, "endpoint error: %v\n", err)
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		if errors.Is(err, envelope.ErrLimitsExceeded) {
			fmt.Fprintf(stderr, "generate error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	reqURL := base + "/v1/generate"
	return callHostedAPI(reqURL, "application/json", raw, apiKey, *spendCap, stdout, stderr, httpClient)
}

func callHostedAPI(reqURL, contentType string, body []byte, apiKey, spendCap string, stdout, stderr io.Writer, httpClient *http.Client) int {
	req, err := http.NewRequest(http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(stderr, "request error: %v\n", err)
		return 2
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", contentType)
	if strings.TrimSpace(spendCap) != "" {
		req.Header.Set("X-Spend-Cap-USD", strings.TrimSpace(spendCap))
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "http error: %v\n", err)
		return 2
	}
	defer resp.Body.Close()
	const maxAPIRespBytes = 20 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIRespBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "response read error: %v\n", err)
		return 2
	}
	if len(respBody) > maxAPIRespBytes {
		fmt.Fprintf(stderr, "response error: body exceeds %d bytes\n", maxAPIRespBytes)
		return 2
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusTooManyRequests {
		_, _ = stderr.Write(respBody)
		if len(respBody) > 0 && respBody[len(respBody)-1] != '\n' {
			_, _ = stderr.Write([]byte("\n"))
		}
		return 3
	}
	if resp.StatusCode == http.StatusUnprocessableEntity && bytes.Contains(respBody, []byte("ERR_HEALTHCARE_PROHIBITED")) {
		_, _ = stderr.Write(respBody)
		if len(respBody) > 0 && respBody[len(respBody)-1] != '\n' {
			_, _ = stderr.Write([]byte("\n"))
		}
		return 2
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = stderr.Write(respBody)
		if len(respBody) > 0 && respBody[len(respBody)-1] != '\n' {
			_, _ = stderr.Write([]byte("\n"))
		}
		return 1
	}

	_, _ = stdout.Write(respBody)
	if len(respBody) > 0 && respBody[len(respBody)-1] != '\n' {
		_, _ = stdout.Write([]byte("\n"))
	}
	return 0
}

// --- MCP JSON-RPC 2.0 stdio server ---

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func cmdMCP(args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	const maxMCPLineBytes = 16 << 20
	reader := bufio.NewReaderSize(stdin, 64<<10)
	enc := json.NewEncoder(stdout)

	for {
		var buf bytes.Buffer
		oversized := false
		for {
			chunk, isPrefix, err := reader.ReadLine()
			if err != nil {
				if errors.Is(err, io.EOF) {
					if buf.Len() == 0 && !oversized {
						return 0
					}
					break
				}
				fmt.Fprintf(stderr, "mcp read error: %v\n", err)
				return 2
			}
			if buf.Len()+len(chunk) > maxMCPLineBytes {
				oversized = true
				buf.Reset()
			} else if !oversized {
				buf.Write(chunk)
			}
			if !isPrefix {
				break
			}
		}
		if oversized {
			_ = enc.Encode(mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{Code: -32600, Message: "request line exceeds maximum size"}})
			continue
		}
		line := bytes.TrimSpace(buf.Bytes())
		if len(line) == 0 {
			continue
		}
		if line[0] == '[' {
			var batch []json.RawMessage
			if err := json.Unmarshal(line, &batch); err != nil || len(batch) == 0 {
				_ = enc.Encode(mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{Code: -32600, Message: "invalid batch"}})
				continue
			}
			var replies []mcpResponse
			for _, rawItem := range batch {
				if resp, hasResp := evalMCPItem(rawItem, httpClient); hasResp {
					replies = append(replies, resp)
				}
			}
			if len(replies) > 0 {
				_ = enc.Encode(replies)
			}
			continue
		}
		if resp, hasResp := evalMCPItem(line, httpClient); hasResp {
			_ = enc.Encode(resp)
		}
	}
}

func evalMCPItem(raw []byte, httpClient *http.Client) (mcpResponse, bool) {
	var req mcpRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{Code: -32700, Message: "parse error"}}, true
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32600, Message: "invalid request"}}, true
	}
	if strings.HasPrefix(req.Method, "notifications/") || len(req.ID) == 0 {
		return mcpResponse{}, false
	}

	switch req.Method {
	case "initialize":
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "edifactlint", "version": resolvedVersion()},
			},
		}, true
	case "ping":
		return mcpResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true
	case "tools/list":
		return mcpResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": mcpToolsList()}}, true
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return mcpResponse{JSONRPC: "2.0", ID: req.ID, Error: &mcpError{Code: -32602, Message: "invalid tools/call params"}}, true
		}
		res, rpcErr := executeMCPTool(params.Name, params.Arguments, httpClient)
		if rpcErr != nil {
			return mcpResponse{JSONRPC: "2.0", ID: req.ID, Error: rpcErr}, true
		}
		return mcpResponse{JSONRPC: "2.0", ID: req.ID, Result: res}, true
	default:
		return mcpResponse{JSONRPC: "2.0", ID: req.ID, Error: &mcpError{Code: -32601, Message: "method not found"}}, true
	}
}

func mcpToolsList() []map[string]any {
	return []map[string]any{
		{
			"name":        "edifact_check",
			"description": "Offline ISO 9735 envelope, UNA delimiter, ? escape, UNOA-UNOY charset, GS1 Mod-10, ISO 6346 container, DESADV CPS tree, and BAPLIE LOC+147 validator.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"payload"},
				"properties": map[string]any{
					"payload": map[string]any{"type": "string", "description": "Raw UN/EDIFACT interchange text"},
				},
			},
		},
		{
			"name":        "edifact_tree",
			"description": "Offline ASCII tree renderer for DESADV CPS packing hierarchies and BAPLIE LOC+147 stowage bayplans.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"payload"},
				"properties": map[string]any{
					"payload": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "edifact_explain",
			"description": "Offline dictionary & check-digit explainer for CONTRL:<code>, ISO 6346 container IDs, SSCC-18, charsets, and EANCOM/SMDG message types.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"query"},
				"properties": map[string]any{
					"query": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "edifact_redact",
			"description": "Scrubs NAD/CTA/COM PII and PRI/MOA/ALC monetary figures while preserving byte structure and valid GS1/ISO 6346 check digits.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"payload"},
				"properties": map[string]any{
					"payload": map[string]any{"type": "string"},
					"keep":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			"name":        "edifact_parse",
			"description": "Calls hosted https://api.edifacthook.dev/v1/parse (requires EDIFACTHOOK_API_KEY) to translate UN/EDIFACT to Domain JSON or DCSA JSON with optional CONTRL/APERAK Ack. Free sandbox key at https://edifacthook.dev (hosted UN/EDIFACT & DCSA API with CONTRL/APERAK Acks).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"payload"},
				"properties": map[string]any{
					"payload":    map[string]any{"type": "string"},
					"ack":        map[string]any{"type": "string", "enum": []string{"contrl", "aperak", "none"}},
					"ack_detail": map[string]any{"type": "string", "enum": []string{"standard", "extended"}},
					"format":     map[string]any{"type": "string", "enum": []string{"domain", "dcsa"}},
					"strict":     map[string]any{"type": "boolean"},
				},
			},
		},
		{
			"name":        "edifact_generate",
			"description": "Calls hosted https://api.edifacthook.dev/v1/generate (requires EDIFACTHOOK_API_KEY) to serialize canonical Domain JSON to deterministic raw EDIFACT. Free sandbox key at https://edifacthook.dev (hosted UN/EDIFACT & DCSA API with CONTRL/APERAK Acks).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"json_payload"},
				"properties": map[string]any{
					"json_payload": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "edifact_ack",
			"description": "Calls hosted https://api.edifacthook.dev/v1/ack (0 units billed; requires EDIFACTHOOK_API_KEY) to synthesize standalone CONTRL or APERAK acknowledgments.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"payload"},
				"properties": map[string]any{
					"payload":    map[string]any{"type": "string"},
					"type":       map[string]any{"type": "string", "enum": []string{"contrl", "aperak"}},
					"ack_detail": map[string]any{"type": "string", "enum": []string{"standard", "extended"}},
				},
			},
		},
	}
}

func mcpTextResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

func executeMCPTool(name string, rawArgs json.RawMessage, httpClient *http.Client) (map[string]any, *mcpError) {
	switch name {
	case "edifact_check":
		var a struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Payload == "" {
			return nil, &mcpError{Code: -32602, Message: "missing payload"}
		}
		ics, err := envelope.ParseAll([]byte(a.Payload))
		if err != nil {
			b, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
			return mcpTextResult(string(b), true), nil
		}
		issues := make([]envelope.Issue, 0)
		for _, ic := range ics {
			issues = append(issues, envelope.Validate(ic)...)
		}
		hasErr := false
		for _, iss := range issues {
			if iss.Severity == "error" {
				hasErr = true
			}
		}
		b, _ := json.MarshalIndent(map[string]any{
			"ok":           !hasErr,
			"delimiters":   ics[0].Delimiters,
			"interchanges": len(ics),
			"issues":       issues,
		}, "", "  ")
		return mcpTextResult(string(b), hasErr), nil

	case "edifact_tree":
		var a struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Payload == "" {
			return nil, &mcpError{Code: -32602, Message: "missing payload"}
		}
		ics, err := envelope.ParseAll([]byte(a.Payload))
		if err != nil {
			return mcpTextResult("parse error: "+err.Error(), true), nil
		}
		var out strings.Builder
		hasErr := false
		for _, ic := range ics {
			issues := envelope.Validate(ic)
			for _, iss := range issues {
				if iss.Severity == "error" {
					hasErr = true
				}
			}
			msgs := ic.AllMessages()
			for i := range msgs {
				msg := msgs[i]
				if msg.MsgType == "DESADV" {
					out.WriteString(envelope.RenderCPSTreeASCII(&msg, envelope.BuildCPSTree(&msg)))
				} else if msg.MsgType == "BAPLIE" {
					out.WriteString(envelope.RenderBAPLIEASCII(&msg))
				}
			}
			for _, iss := range issues {
				if iss.Severity == "error" || iss.Severity == "warning" {
					fmt.Fprintf(&out, "[%s] %s: %s\n", strings.ToUpper(iss.Severity), iss.Code, iss.Message)
				}
			}
		}
		if out.Len() == 0 {
			return mcpTextResult("No DESADV or BAPLIE messages found.", hasErr), nil
		}
		return mcpTextResult(out.String(), hasErr), nil

	case "edifact_explain":
		var a struct {
			Query string `json:"query"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Query == "" {
			return nil, &mcpError{Code: -32602, Message: "missing query"}
		}
		res, ok := envelope.Explain(a.Query)
		if !ok {
			return mcpTextResult("No dictionary entry found for "+a.Query, true), nil
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return mcpTextResult(string(b), false), nil

	case "edifact_redact":
		var a struct {
			Payload string   `json:"payload"`
			Keep    []string `json:"keep"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Payload == "" {
			return nil, &mcpError{Code: -32602, Message: "missing payload"}
		}
		keepMap := make(map[string]bool)
		for _, k := range a.Keep {
			keepMap[strings.ToUpper(strings.TrimSpace(k))] = true
		}
		red, err := envelope.RedactWithOptions([]byte(a.Payload), envelope.RedactOptions{KeepSegments: keepMap})
		if err != nil {
			return mcpTextResult("redact error: "+err.Error(), true), nil
		}
		return mcpTextResult(string(red), false), nil

	case "edifact_parse", "edifact_generate", "edifact_ack":
		apiKey := strings.TrimSpace(os.Getenv("EDIFACTHOOK_API_KEY"))
		if apiKey == "" {
			return mcpTextResult("EDIFACTHOOK_API_KEY is not configured. Obtain a free 100-unit/month sandbox API key at https://edifacthook.dev ($39/mo Metered Pro with 2,500 units/mo internal use, or $199/mo Platform / OEM with 50,000 units/mo + unrestricted OEM embedding) and set EDIFACTHOOK_API_KEY in your MCP environment.", true), nil
		}
		base, err := validateAPIEndpoint(apiEndpoint(""))
		if err != nil {
			return mcpTextResult("endpoint error: "+err.Error(), true), nil
		}
		var reqURL, contentType string
		var body []byte
		switch name {
		case "edifact_parse":
			var a struct {
				Payload   string `json:"payload"`
				Ack       string `json:"ack"`
				AckDetail string `json:"ack_detail"`
				Format    string `json:"format"`
				Strict    bool   `json:"strict"`
			}
			if err := json.Unmarshal(rawArgs, &a); err != nil || a.Payload == "" {
				return nil, &mcpError{Code: -32602, Message: "missing payload"}
			}
			q := url.Values{}
			if a.Ack != "" {
				q.Set("ack", a.Ack)
			}
			if a.AckDetail != "" {
				q.Set("ack_detail", a.AckDetail)
			}
			if a.Format != "" {
				q.Set("format", a.Format)
			}
			if a.Strict {
				q.Set("strict", strconv.FormatBool(a.Strict))
			}
			reqURL = base + "/v1/parse?" + q.Encode()
			contentType = "text/plain; charset=utf-8"
			body = []byte(a.Payload)
		case "edifact_generate":
			var a struct {
				JSONPayload string `json:"json_payload"`
			}
			if err := json.Unmarshal(rawArgs, &a); err != nil || a.JSONPayload == "" {
				return nil, &mcpError{Code: -32602, Message: "missing json_payload"}
			}
			reqURL = base + "/v1/generate"
			contentType = "application/json"
			body = []byte(a.JSONPayload)
		case "edifact_ack":
			var a struct {
				Payload   string `json:"payload"`
				Type      string `json:"type"`
				AckDetail string `json:"ack_detail"`
			}
			if err := json.Unmarshal(rawArgs, &a); err != nil || a.Payload == "" {
				return nil, &mcpError{Code: -32602, Message: "missing payload"}
			}
			q := url.Values{}
			t := a.Type
			if t == "" {
				t = "contrl"
			}
			q.Set("type", t)
			if a.AckDetail != "" {
				q.Set("ack_detail", a.AckDetail)
			}
			reqURL = base + "/v1/ack?" + q.Encode()
			contentType = "text/plain; charset=utf-8"
			body = []byte(a.Payload)
		}
		req, err := http.NewRequest(http.MethodPost, reqURL, bytes.NewReader(body))
		if err != nil {
			return mcpTextResult("request error: "+err.Error(), true), nil
		}
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("Content-Type", contentType)
		resp, err := httpClient.Do(req)
		if err != nil {
			return mcpTextResult("http error: "+err.Error(), true), nil
		}
		defer resp.Body.Close()
		const maxAPIRespBytes = 20 << 20
		respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIRespBytes+1))
		if err != nil {
			return mcpTextResult("response read error: "+err.Error(), true), nil
		}
		if len(respBytes) > maxAPIRespBytes {
			return mcpTextResult(fmt.Sprintf("response error: body exceeds %d bytes", maxAPIRespBytes), true), nil
		}
		return mcpTextResult(string(respBytes), resp.StatusCode < 200 || resp.StatusCode >= 300), nil
	default:
		return nil, &mcpError{Code: -32601, Message: "unknown tool: " + name}
	}
}
