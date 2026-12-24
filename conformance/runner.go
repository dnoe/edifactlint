package conformance

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/edifactlint/pkg/envelope"
)

func resolveProfiles(cfg Config) ([]string, error) {
	raw := cfg.Profiles
	if len(raw) == 0 {
		if strings.TrimSpace(cfg.APIKey) != "" {
			raw = []string{ProfileAll}
		} else {
			raw = []string{ProfilePublic}
		}
	}
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, item := range raw {
		for _, tok := range strings.Split(item, ",") {
			p := strings.ToLower(strings.TrimSpace(tok))
			switch p {
			case "":
				continue
			case ProfilePublic, ProfileHealthcare, ProfileAck, ProfileNegative, ProfileParse, ProfileGenerate, ProfileRoundtrip:
				add(p)
			case ProfileZeroCost:
				add(ProfilePublic)
				add(ProfileHealthcare)
				add(ProfileAck)
				add(ProfileNegative)
			case ProfileAll:
				add(ProfilePublic)
				add(ProfileHealthcare)
				add(ProfileAck)
				add(ProfileNegative)
				add(ProfileParse)
				add(ProfileGenerate)
				add(ProfileRoundtrip)
			default:
				return nil, fmt.Errorf("unknown conformance profile %q", p)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid conformance profiles selected")
	}
	return out, nil
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func hasProfile(list []string, target string) bool {
	for _, p := range list {
		if p == target {
			return true
		}
	}
	return false
}

// Run executes the requested conformance profiles against cfg.BaseURL and cfg.WebURL.
func Run(ctx context.Context, cfg Config) (*SuiteReport, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.edifacthook.dev"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if strings.TrimSpace(cfg.WebURL) == "" {
		if strings.HasPrefix(cfg.BaseURL, "https://api.edifacthook.dev") {
			cfg.WebURL = "https://edifacthook.dev"
		} else {
			cfg.WebURL = cfg.BaseURL
		}
	}
	cfg.WebURL = strings.TrimRight(strings.TrimSpace(cfg.WebURL), "/")

	if cfg.UpdateGolden {
		if !cfg.AllowRemoteUpdate && !isLoopbackURL(cfg.BaseURL) {
			return nil, fmt.Errorf("refusing --update-golden against non-loopback host %q (pass --allow-remote-update to override)", cfg.BaseURL)
		}
		if strings.TrimSpace(cfg.TestdataDir) == "" {
			return nil, errors.New("--testdata-dir must be set when --update-golden is enabled")
		}
	}

	profiles, err := resolveProfiles(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if strings.TrimSpace(cfg.UserAgent) == "" {
		cfg.UserAgent = "edifactconform/0.1.0"
	}

	if strings.TrimSpace(cfg.TestdataDir) != "" {
		if info, statErr := os.Stat(cfg.TestdataDir); statErr != nil || !info.IsDir() {
			if statErr != nil {
				return nil, fmt.Errorf("testdata-dir %q: %w", cfg.TestdataDir, statErr)
			}
			return nil, fmt.Errorf("testdata-dir %q is not a directory", cfg.TestdataDir)
		}
	}

	loader := newCorpusLoader(cfg.TestdataDir)
	runStart := time.Now().UTC()

	rep := &SuiteReport{
		BaseURL:   cfg.BaseURL,
		WebURL:    cfg.WebURL,
		Profiles:  profiles,
		StartedAt: runStart.Format(time.RFC3339),
	}

	needsAuth := false
	for _, p := range profiles {
		if p != ProfilePublic {
			needsAuth = true
			break
		}
	}
	if cfg.RequireAuth && strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("--require-auth specified but APIKey is empty")
	}

	if strings.TrimSpace(cfg.APIKey) != "" && (cfg.StrictBilling || needsAuth) {
		snap, err := fetchUsage(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("pre-run GET /v1/usage: %w", err)
		}
		rep.UsageBefore = snap
	}

	addResult := func(cr CaseResult) {
		rep.Results = append(rep.Results, cr)
		switch cr.Status {
		case "pass":
			rep.Passed++
		case "fail":
			rep.Failed++
		case "skip":
			rep.Skipped++
		}
		rep.TotalUnitsBilled += cr.UnitsBilled
	}

	matchesFilter := func(name string) bool {
		if strings.TrimSpace(cfg.Filter) == "" {
			return true
		}
		return strings.Contains(strings.ToLower(name), strings.ToLower(strings.TrimSpace(cfg.Filter)))
	}

	if hasProfile(profiles, ProfilePublic) {
		runPublicChecks(ctx, cfg, loader, matchesFilter, addResult)
	}

	if needsAuth && strings.TrimSpace(cfg.APIKey) == "" {
		addResult(CaseResult{
			Name:    "auth_profiles_skipped",
			Profile: strings.Join(profiles, ","),
			Status:  "skip",
			Reason:  "EDIFACTHOOK_API_KEY not provided; authenticated profiles skipped",
		})
	} else {
		if hasProfile(profiles, ProfileHealthcare) {
			runHealthcareChecks(ctx, cfg, loader, matchesFilter, addResult)
		}
		if hasProfile(profiles, ProfileAck) {
			runAckChecks(ctx, cfg, loader, matchesFilter, addResult)
		}
		if hasProfile(profiles, ProfileNegative) {
			runNegativeChecks(ctx, cfg, loader, matchesFilter, addResult)
		}
		if hasProfile(profiles, ProfileParse) {
			runParseChecks(ctx, cfg, loader, matchesFilter, addResult)
			if cfg.SMTP != nil && matchesFilter("smtp_negative_and_mime_delivery") {
				runSMTPChecks(ctx, cfg, cfg.SMTP, addResult)
			}
		}
		if hasProfile(profiles, ProfileGenerate) {
			runGenerateChecks(ctx, cfg, loader, matchesFilter, addResult)
		}
		if hasProfile(profiles, ProfileRoundtrip) {
			runRoundtripChecks(ctx, cfg, loader, matchesFilter, addResult)
		}
	}

	if strings.TrimSpace(cfg.APIKey) != "" && (cfg.StrictBilling || needsAuth) {
		snap, err := fetchUsage(ctx, cfg)
		if err != nil {
			addResult(CaseResult{
				Name:   "post_run_usage_reconcile",
				Status: "fail",
				Reason: fmt.Sprintf("post-run GET /v1/usage: %v", err),
			})
		} else {
			rep.UsageAfter = snap
			if cfg.StrictBilling && rep.UsageBefore != nil {
				delta := rep.UsageAfter.UnitsUsed - rep.UsageBefore.UnitsUsed
				if delta != rep.TotalUnitsBilled {
					addResult(CaseResult{
						Name:   "strict_billing_delta_check",
						Status: "fail",
						Reason: fmt.Sprintf("billing delta %d != TotalUnitsBilled %d", delta, rep.TotalUnitsBilled),
					})
				} else {
					addResult(CaseResult{
						Name:   "strict_billing_delta_check",
						Status: "pass",
					})
				}
			}
		}
	}

	rep.DurationMs = time.Since(runStart).Milliseconds()
	return rep, nil
}

func doReq(ctx context.Context, cfg Config, method, fullURL, contentType string, body []byte, auth bool) (int, http.Header, []byte, error) {
	if cfg.Pacing > 0 {
		select {
		case <-time.After(cfg.Pacing):
		case <-ctx.Done():
			return 0, nil, nil, ctx.Err()
		}
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", cfg.UserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth && strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
	}
	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	const maxAPIRespBytes = 20 << 20
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIRespBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if len(respBytes) > maxAPIRespBytes {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("response body exceeds %d bytes", maxAPIRespBytes)
	}
	return resp.StatusCode, resp.Header, respBytes, nil
}

func fetchUsage(ctx context.Context, cfg Config) (*UsageSnapshot, error) {
	code, _, body, err := doReq(ctx, cfg, http.MethodGet, cfg.BaseURL+"/v1/usage", "", nil, true)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	var snap UsageSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func runPublicChecks(ctx context.Context, cfg Config, loader corpusLoader, matches func(string) bool, add func(CaseResult)) {
	checkHTTP := func(name, fullURL string, wantStatus int, wantSubstr string) {
		if !matches(name) {
			return
		}
		start := time.Now()
		code, hdr, body, err := doReq(ctx, cfg, http.MethodGet, fullURL, "", nil, false)
		cr := CaseResult{Name: name, Profile: ProfilePublic, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			return
		}
		if code != wantStatus {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected HTTP %d, got %d (%s)", wantStatus, code, strings.TrimSpace(string(body)))
			add(cr)
			return
		}
		if wantSubstr != "" && !bytes.Contains(body, []byte(wantSubstr)) {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("response missing %q", wantSubstr)
			add(cr)
			return
		}
		if wantStatus == http.StatusForbidden {
			if cc := strings.ToLower(hdr.Get("Cache-Control")); !strings.Contains(cc, "no-store") {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("403 endpoint missing Cache-Control: no-store (got %q)", cc)
				add(cr)
				return
			}
		}
		cr.Status = "pass"
		add(cr)
	}

	checkHTTP("public_healthz", cfg.BaseURL+"/healthz", 200, `"ok":true`)
	checkHTTP("public_web_index", cfg.WebURL+"/", 200, "edifacthook")
	checkHTTP("public_web_inspector_js", cfg.WebURL+"/inspector.js", 200, "")
	checkHTTP("public_web_feedback_js", cfg.WebURL+"/feedback.js", 200, "fb-dialog")
	checkHTTP("public_web_favicon", cfg.WebURL+"/favicon.svg", 200, "<svg")
	checkHTTP("public_web_terms", cfg.WebURL+"/terms", 200, "Terms of Service")
	checkHTTP("public_web_privacy", cfg.WebURL+"/privacy", 200, "Zero Payload Retention")
	checkHTTP("public_web_docs_index", cfg.WebURL+"/docs", 200, "UN/EDIFACT")
	checkHTTP("public_llms_txt", cfg.WebURL+"/llms.txt", 200, "edifacthook")
	checkHTTP("public_robots_txt", cfg.WebURL+"/robots.txt", 200, "Sitemap:")
	checkHTTP("public_openapi_json", cfg.WebURL+"/openapi.json", 200, `"openapi": "3.1.0"`)
	checkHTTP("public_sitemap_xml", cfg.WebURL+"/sitemap.xml", 200, "<urlset")

	// All 12 SEO /docs/* pages
	docSlugs := []string{
		"eu-retail-eancom-orders-desadv-invoic-workflow",
		"ocean-container-codeco-coarri-baplie-dcsa-pipeline",
		"smtp-email-and-as2-to-edifact-webhook-pipeline",
		"x12-to-edifact-mapping-856-desadv-810-invoic",
		"edifact-contrl-uci-ucm-ucs-error-codes",
		"edifact-una-service-string-and-release-character-escaping",
		"edifact-unt-unz-segment-count-off-by-one",
		"edifact-desadv-cps-packing-hierarchy-sscc-18",
		"iso-6346-container-number-check-digit-codeco-baplie",
		"edifact-baplie-22-vs-31-bay-row-tier-stowage",
		"edifact-invoic-moa-tax-alc-vat-reconciliation",
		"headless-edifact-api-vs-orderful-edination-vans",
	}
	for _, slug := range docSlugs {
		checkHTTP("public_doc_"+slug, cfg.WebURL+"/docs/"+slug, 200, "application/ld+json")
	}

	// Gzip landing budget check (/ + /inspector.js < 48 KiB)
	if matches("public_web_gzip_budget") {
		start := time.Now()
		_, _, idxBody, err1 := doReq(ctx, cfg, http.MethodGet, cfg.WebURL+"/", "", nil, false)
		_, _, jsBody, err2 := doReq(ctx, cfg, http.MethodGet, cfg.WebURL+"/inspector.js", "", nil, false)
		cr := CaseResult{Name: "public_web_gzip_budget", Profile: ProfilePublic, DurationMs: time.Since(start).Milliseconds()}
		if err1 != nil || err2 != nil {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("fetch error: %v %v", err1, err2)
		} else {
			var gz bytes.Buffer
			gw := gzip.NewWriter(&gz)
			_, _ = gw.Write(idxBody)
			_, _ = gw.Write(jsBody)
			_ = gw.Close()
			if gz.Len() > 48*1024 {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("combined gzipped / + /inspector.js is %d bytes (> 48 KiB)", gz.Len())
			} else {
				cr.Status = "pass"
			}
		}
		add(cr)
	}

	// Fail-closed 403 internal/observability endpoints
	checkHTTP("public_failclosed_varz", cfg.BaseURL+"/varz", 403, "")
	checkHTTP("public_failclosed_statusz", cfg.BaseURL+"/statusz", 403, "")
	if matches("public_failclosed_smtp_ingest") {
		start := time.Now()
		code, hdr, _, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/internal/smtp/ingest", "message/rfc822", []byte("Subject: x\r\n\r\nhi"), false)
		cr := CaseResult{Name: "public_failclosed_smtp_ingest", Profile: ProfilePublic, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil || code != 403 || !strings.Contains(strings.ToLower(hdr.Get("Cache-Control")), "no-store") {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected 403 no-store, got %d err=%v", code, err)
		} else {
			cr.Status = "pass"
		}
		add(cr)
	}
	if matches("public_failclosed_cron_flush") {
		start := time.Now()
		code, hdr, _, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/internal/cron/flush-meters", "", nil, false)
		cr := CaseResult{Name: "public_failclosed_cron_flush", Profile: ProfilePublic, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil || code != 403 || !strings.Contains(strings.ToLower(hdr.Get("Cache-Control")), "no-store") {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected 403 no-store, got %d err=%v", code, err)
		} else {
			cr.Status = "pass"
		}
		add(cr)
	}

	// Unauthenticated 401 checks on /v1/*
	for _, ep := range []struct {
		name, method, path string
	}{
		{"public_unauth_parse", http.MethodPost, "/v1/parse"},
		{"public_unauth_generate", http.MethodPost, "/v1/generate"},
		{"public_unauth_ack", http.MethodPost, "/v1/ack"},
		{"public_unauth_usage", http.MethodGet, "/v1/usage"},
		{"public_unauth_routes", http.MethodGet, "/v1/routes"},
	} {
		if !matches(ep.name) {
			continue
		}
		start := time.Now()
		code, _, body, err := doReq(ctx, cfg, ep.method, cfg.BaseURL+ep.path, "text/plain", []byte("UNA:+.? '"), false)
		cr := CaseResult{Name: ep.name, Profile: ProfilePublic, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil || code != 401 || !bytes.Contains(body, []byte("ERR_UNAUTHORIZED")) {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected 401 ERR_UNAUTHORIZED, got %d (%s) err=%v", code, strings.TrimSpace(string(body)), err)
		} else {
			cr.Status = "pass"
		}
		add(cr)
	}

	// Public /v1/demo/inspect golden checks
	files, _ := loader.listFiles("public", ".edi")
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".edi")
		name := "public_demo_" + base
		if !matches(name) {
			continue
		}
		start := time.Now()
		raw, err := loader.readFile(f)
		cr := CaseResult{Name: name, Profile: ProfilePublic}
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		code, _, body, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/demo/inspect", "text/plain; charset=utf-8", raw, false)
		cr.HTTPStatus = code
		cr.DurationMs = time.Since(start).Milliseconds()
		if err != nil || code != 200 {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected 200, got %d (%s) err=%v", code, strings.TrimSpace(string(body)), err)
			add(cr)
			continue
		}
		if wantBytes, err := loader.readFile(strings.TrimSuffix(f, ".edi") + ".json"); err == nil {
			norm, err := NormalizeParseResponse(body)
			if err != nil {
				cr.Status = "fail"
				cr.Reason = err.Error()
				add(cr)
				continue
			}
			dec := json.NewDecoder(bytes.NewReader(wantBytes))
			dec.UseNumber()
			var wantMap any
			if err := dec.Decode(&wantMap); err != nil {
				cr.Status = "fail"
				cr.Reason = err.Error()
				add(cr)
				continue
			}
			if diff := CompareSubset(wantMap, norm, "$"); diff != "" {
				cr.Status = "fail"
				cr.Reason = "golden mismatch"
				cr.Diff = diff
				add(cr)
				continue
			}
		}
		cr.Status = "pass"
		add(cr)
	}
}

func runHealthcareChecks(ctx context.Context, cfg Config, loader corpusLoader, matches func(string) bool, add func(CaseResult)) {
	files, _ := loader.listFiles("healthcare", ".edi")
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".edi")
		name := "healthcare_" + base
		if !matches(name) {
			continue
		}
		start := time.Now()
		raw, _ := loader.readFile(f)
		code, hdr, body, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/parse", "text/plain; charset=utf-8", raw, true)
		cr := CaseResult{Name: name, Profile: ProfileHealthcare, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("ERR_HEALTHCARE_PROHIBITED")) {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected 422 ERR_HEALTHCARE_PROHIBITED, got %d: %s", code, strings.TrimSpace(string(body)))
			add(cr)
			continue
		}
		if hdr.Get("X-Meter-Units") != "" && hdr.Get("X-Meter-Units") != "0" {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected X-Meter-Units=0, got %q", hdr.Get("X-Meter-Units"))
			add(cr)
			continue
		}
		cr.Status = "pass"
		add(cr)
	}
}

func runAckChecks(ctx context.Context, cfg Config, loader corpusLoader, matches func(string) bool, add func(CaseResult)) {
	files, _ := loader.listFiles("ack", ".edi")
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".edi")
		for _, ackType := range []string{"contrl", "aperak"} {
			name := "ack_" + ackType + "_" + base
			if !matches(name) {
				continue
			}
			start := time.Now()
			raw, _ := loader.readFile(f)
			code, hdr, body, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/ack?type="+ackType, "text/plain; charset=utf-8", raw, true)
			cr := CaseResult{Name: name, Profile: ProfileAck, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
			if err != nil || code != 200 {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("expected 200, got %d (%s) err=%v", code, strings.TrimSpace(string(body)), err)
				add(cr)
				continue
			}
			if hdr.Get("X-Meter-Units") != "0" {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("expected X-Meter-Units=0 on /v1/ack, got %q", hdr.Get("X-Meter-Units"))
				add(cr)
				continue
			}
			var resp struct {
				AckEDIFACT  string `json:"ack_edifact"`
				UnitsBilled int64  `json:"units_billed"`
			}
			if err := json.Unmarshal(body, &resp); err != nil || resp.AckEDIFACT == "" || resp.UnitsBilled != 0 {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("invalid ack payload (units=%d err=%v)", resp.UnitsBilled, err)
				add(cr)
				continue
			}
			if _, err := NormalizeAckEDIFACT(resp.AckEDIFACT); err != nil {
				cr.Status = "fail"
				cr.Reason = err.Error()
				add(cr)
				continue
			}
			cr.Status = "pass"
			add(cr)
		}
	}
}

func runNegativeChecks(ctx context.Context, cfg Config, loader corpusLoader, matches func(string) bool, add func(CaseResult)) {
	files, _ := loader.listFiles("negative", ".edi")
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".edi")
		name := "negative_" + base
		if !matches(name) {
			continue
		}
		start := time.Now()
		raw, _ := loader.readFile(f)
		metaBytes, _ := loader.readFile(strings.TrimSuffix(f, ".edi") + ".json")
		var meta struct {
			ExpectHTTP      int      `json:"expect_http"`
			Strict          bool     `json:"strict"`
			ExpectCodes     []string `json:"expect_codes"`
			ExpectErrorCode string   `json:"expect_error_code"`
		}
		if len(metaBytes) > 0 {
			_ = json.Unmarshal(metaBytes, &meta)
		}
		if meta.ExpectHTTP == 0 {
			meta.ExpectHTTP = 422
		}
		q := ""
		if meta.Strict {
			q = "?strict=true"
		}
		code, _, body, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/parse"+q, "text/plain; charset=utf-8", raw, true)
		cr := CaseResult{Name: name, Profile: ProfileNegative, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		if code != meta.ExpectHTTP {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected HTTP %d, got %d: %s", meta.ExpectHTTP, code, strings.TrimSpace(string(body)))
			add(cr)
			continue
		}
		if meta.ExpectErrorCode != "" && !bytes.Contains(body, []byte(meta.ExpectErrorCode)) {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected error_code %q in %s", meta.ExpectErrorCode, strings.TrimSpace(string(body)))
			add(cr)
			continue
		}
		for _, ec := range meta.ExpectCodes {
			if !bytes.Contains(body, []byte(ec)) {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("expected diagnostic code %q in %s", ec, strings.TrimSpace(string(body)))
				add(cr)
				goto nextFile
			}
		}
		cr.Status = "pass"
		add(cr)
	nextFile:
	}
}

func runParseChecks(ctx context.Context, cfg Config, loader corpusLoader, matches func(string) bool, add func(CaseResult)) {
	files, _ := loader.listFiles("parse", ".edi")
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".edi")
		name := "parse_" + base
		if !matches(name) {
			continue
		}
		start := time.Now()
		raw, _ := loader.readFile(f)
		q := "?ack=contrl"
		if strings.HasSuffix(base, "_dcsa") {
			q = "?format=dcsa&ack=contrl"
		}
		code, hdr, body, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/parse"+q, "text/plain; charset=utf-8", raw, true)
		cr := CaseResult{Name: name, Profile: ProfileParse, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil || code != 200 {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected 200, got %d (%s) err=%v", code, strings.TrimSpace(string(body)), err)
			add(cr)
			continue
		}
		units, err := parseBillingHeaders(hdr)
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		cr.UnitsBilled = units

		norm, err := NormalizeParseResponse(body)
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}

		goldenRel := strings.TrimSuffix(f, ".edi") + ".json"
		if cfg.UpdateGolden {
			b, _ := json.MarshalIndent(norm, "", "  ")
			_ = loader.writeGolden(goldenRel, append(b, '\n'))
		} else if wantBytes, err := loader.readFile(goldenRel); err == nil {
			dec := json.NewDecoder(bytes.NewReader(wantBytes))
			dec.UseNumber()
			var wantMap any
			if err := dec.Decode(&wantMap); err != nil {
				cr.Status = "fail"
				cr.Reason = err.Error()
				add(cr)
				continue
			}
			if diff := CompareSubset(wantMap, norm, "$"); diff != "" {
				cr.Status = "fail"
				cr.Reason = "golden mismatch"
				cr.Diff = diff
				add(cr)
				continue
			}
		}

		cr.Status = "pass"
		add(cr)
	}
}

func runGenerateChecks(ctx context.Context, cfg Config, loader corpusLoader, matches func(string) bool, add func(CaseResult)) {
	files, _ := loader.listFiles("generate", ".json")
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".json")
		name := "generate_" + base
		if !matches(name) {
			continue
		}
		start := time.Now()
		reqBytes, _ := loader.readFile(f)
		code, hdr, body, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/generate", "application/json", reqBytes, true)
		cr := CaseResult{Name: name, Profile: ProfileGenerate, HTTPStatus: code, DurationMs: time.Since(start).Milliseconds()}
		if err != nil || code != 200 {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("expected 200, got %d (%s) err=%v", code, strings.TrimSpace(string(body)), err)
			add(cr)
			continue
		}
		units, err := parseBillingHeaders(hdr)
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		cr.UnitsBilled = units

		var genResp struct {
			OK      bool   `json:"ok"`
			EDIFACT string `json:"edifact"`
		}
		if err := json.Unmarshal(body, &genResp); err != nil || !genResp.OK || genResp.EDIFACT == "" {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("invalid generate response: %s", strings.TrimSpace(string(body)))
			add(cr)
			continue
		}
		ic, err := envelope.Parse([]byte(genResp.EDIFACT))
		if err != nil {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("generated EDIFACT failed envelope.Parse: %v\n%s", err, genResp.EDIFACT)
			add(cr)
			continue
		}
		for _, iss := range envelope.Validate(ic) {
			if iss.Severity == "error" {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("generated EDIFACT failed envelope.Validate: %s: %s", iss.Code, iss.Message)
				add(cr)
				goto nextGen
			}
		}
		cr.Status = "pass"
		add(cr)
	nextGen:
	}
}

func runRoundtripChecks(ctx context.Context, cfg Config, loader corpusLoader, matches func(string) bool, add func(CaseResult)) {
	files, _ := loader.listFiles("roundtrip", ".edi")
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".edi")
		name := "roundtrip_" + base
		if !matches(name) {
			continue
		}
		start := time.Now()
		raw, _ := loader.readFile(f)
		cr := CaseResult{Name: name, Profile: ProfileRoundtrip}

		// Step 1: Parse original EDIFACT
		c1, h1, b1, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/parse", "text/plain; charset=utf-8", raw, true)
		if err != nil || c1 != 200 {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("step1 parse HTTP %d (%s) err=%v", c1, strings.TrimSpace(string(b1)), err)
			cr.DurationMs = time.Since(start).Milliseconds()
			add(cr)
			continue
		}
		u1, err := parseBillingHeaders(h1)
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		cr.UnitsBilled += u1

		var parsed1 struct {
			Interchange map[string]any   `json:"interchange"`
			Messages    []map[string]any `json:"messages"`
		}
		dec := json.NewDecoder(bytes.NewReader(b1))
		dec.UseNumber()
		if err := dec.Decode(&parsed1); err != nil || len(parsed1.Messages) == 0 {
			cr.Status = "fail"
			cr.Reason = "step1 parse decode failed"
			add(cr)
			continue
		}

		// Step 2: Generate back from parsed domain JSON
		genReqBody, _ := json.Marshal(map[string]any{
			"interchange": parsed1.Interchange,
			"messages":    parsed1.Messages,
		})
		c2, h2, b2, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/generate", "application/json", genReqBody, true)
		if err != nil || c2 != 200 {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("step2 generate HTTP %d (%s) err=%v", c2, strings.TrimSpace(string(b2)), err)
			cr.DurationMs = time.Since(start).Milliseconds()
			add(cr)
			continue
		}
		u2, err := parseBillingHeaders(h2)
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		cr.UnitsBilled += u2

		var genOut struct {
			EDIFACT string `json:"edifact"`
		}
		_ = json.Unmarshal(b2, &genOut)

		// Step 3: Re-parse generated EDIFACT
		c3, h3, b3, err := doReq(ctx, cfg, http.MethodPost, cfg.BaseURL+"/v1/parse", "text/plain; charset=utf-8", []byte(genOut.EDIFACT), true)
		if err != nil || c3 != 200 {
			cr.Status = "fail"
			cr.Reason = fmt.Sprintf("step3 re-parse HTTP %d (%s) err=%v", c3, strings.TrimSpace(string(b3)), err)
			cr.DurationMs = time.Since(start).Milliseconds()
			add(cr)
			continue
		}
		u3, err := parseBillingHeaders(h3)
		if err != nil {
			cr.Status = "fail"
			cr.Reason = err.Error()
			add(cr)
			continue
		}
		cr.UnitsBilled += u3

		var parsed2 struct {
			Messages []map[string]any `json:"messages"`
		}
		dec2 := json.NewDecoder(bytes.NewReader(b3))
		dec2.UseNumber()
		if err := dec2.Decode(&parsed2); err != nil || len(parsed2.Messages) != len(parsed1.Messages) {
			cr.Status = "fail"
			cr.Reason = "step3 message count mismatch"
			add(cr)
			continue
		}

		// Compare msg_type and domain objects semantically
		for i := range parsed1.Messages {
			if parsed1.Messages[i]["msg_type"] != parsed2.Messages[i]["msg_type"] {
				cr.Status = "fail"
				cr.Reason = fmt.Sprintf("msg[%d] type changed %v -> %v", i, parsed1.Messages[i]["msg_type"], parsed2.Messages[i]["msg_type"])
				add(cr)
				goto nextRT
			}
			if diff := CompareSubset(parsed1.Messages[i]["domain"], parsed2.Messages[i]["domain"], fmt.Sprintf("messages[%d].domain", i)); diff != "" {
				cr.Status = "fail"
				cr.Reason = "roundtrip semantic mismatch"
				cr.Diff = diff
				add(cr)
				goto nextRT
			}
		}

		cr.HTTPStatus = c3
		cr.Status = "pass"
		cr.DurationMs = time.Since(start).Milliseconds()
		add(cr)
	nextRT:
	}
}

func parseBillingHeaders(hdr http.Header) (int64, error) {
	if rid := hdr.Get("X-Request-Id"); !reqIDRegexp.MatchString(rid) {
		return 0, fmt.Errorf("missing or invalid X-Request-Id header %q", rid)
	}
	if pt := hdr.Get("X-Parse-Time-Us"); pt == "" {
		return 0, errors.New("missing X-Parse-Time-Us header")
	}
	if hdr.Get("X-Period-Units-Used") == "" {
		return 0, errors.New("missing X-Period-Units-Used header")
	}
	mu := hdr.Get("X-Meter-Units")
	u, err := strconv.ParseInt(mu, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid X-Meter-Units header %q: %w", mu, err)
	}
	return u, nil
}

// FormatText formats a SuiteReport as human-readable diagnostic output.
func FormatText(rep *SuiteReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "edifactconform: %s (web: %s) profiles=%s\n", rep.BaseURL, rep.WebURL, strings.Join(rep.Profiles, ","))
	for _, r := range rep.Results {
		mark := "PASS"
		switch r.Status {
		case "fail":
			mark = "FAIL"
		case "skip":
			mark = "SKIP"
		}
		line := fmt.Sprintf("  [%s] %-42s (%s, %dms, units=%d)", mark, r.Name, r.Profile, r.DurationMs, r.UnitsBilled)
		if r.Reason != "" {
			line += " — " + r.Reason
		}
		if r.Diff != "" {
			line += "\n         diff: " + r.Diff
		}
		b.WriteString(line + "\n")
	}
	fmt.Fprintf(&b, "Summary: passed=%d failed=%d skipped=%d total_units_billed=%d duration=%dms\n",
		rep.Passed, rep.Failed, rep.Skipped, rep.TotalUnitsBilled, rep.DurationMs)
	if rep.UsageBefore != nil && rep.UsageAfter != nil {
		fmt.Fprintf(&b, "Usage: before=%d after=%d delta=%d\n",
			rep.UsageBefore.UnitsUsed, rep.UsageAfter.UnitsUsed, rep.UsageAfter.UnitsUsed-rep.UsageBefore.UnitsUsed)
	}
	return b.String()
}
