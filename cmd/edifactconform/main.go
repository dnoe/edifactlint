package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dnoe/edifactlint/conformance"
)

var (
	version = "0.2.5"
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

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("edifactconform", flag.ContinueOnError)
	fs.SetOutput(stderr)

	defBase := strings.TrimSpace(os.Getenv("EDIFACTHOOK_BASE_URL"))
	if defBase == "" {
		defBase = "https://api.edifacthook.dev"
	}
	defWeb := strings.TrimSpace(os.Getenv("EDIFACTHOOK_WEB_URL"))
	defKey := strings.TrimSpace(os.Getenv("EDIFACTHOOK_API_KEY"))

	baseURL := fs.String("base-url", defBase, "API base URL")
	webURL := fs.String("web-url", defWeb, "Web UI base URL")
	apiKey := fs.String("api-key", defKey, "API key ($EDIFACTHOOK_API_KEY)")
	profile := fs.String("profile", "", "conformance profile(s): public, healthcare, ack, negative, parse, generate, roundtrip, zero-cost, all")
	filter := fs.String("filter", "", "substring filter for case names")
	requireAuth := fs.Bool("require-auth", false, "fail if API key is missing for auth profiles")
	strictBilling := fs.Bool("strict-billing", false, "verify exact GET /v1/usage delta equals TotalUnitsBilled")
	pacingMs := fs.Int("pacing-ms", 0, "optional delay in ms between requests")
	format := fs.String("format", "text", "output format: text or json")
	updateGolden := fs.Bool("update-golden", false, "update golden JSON files on disk (requires --testdata-dir)")
	allowRemoteUpdate := fs.Bool("allow-remote-update", false, "allow --update-golden against non-loopback hosts")
	testdataDir := fs.String("testdata-dir", "", "override embedded testdata directory")
	timeout := fs.Duration("timeout", 90*time.Second, "overall suite timeout")
	showVer := fs.Bool("version", false, "print version")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVer {
		fmt.Fprintf(stdout, "edifactconform %s (%s)\n", resolvedVersion(), commit)
		return 0
	}

	var profiles []string
	if strings.TrimSpace(*profile) != "" {
		profiles = []string{*profile}
	}
	strictSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "strict-billing" {
			strictSet = true
		}
	})
	if !strictSet && strings.TrimSpace(*apiKey) != "" && strings.TrimSpace(*profile) == "" {
		*strictBilling = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	rep, err := conformance.Run(ctx, conformance.Config{
		BaseURL:           *baseURL,
		WebURL:            *webURL,
		APIKey:            *apiKey,
		Profiles:          profiles,
		Filter:            *filter,
		RequireAuth:       *requireAuth,
		StrictBilling:     *strictBilling,
		UpdateGolden:      *updateGolden,
		AllowRemoteUpdate: *allowRemoteUpdate,
		TestdataDir:       *testdataDir,
		Pacing:            time.Duration(*pacingMs) * time.Millisecond,
		HTTPClient:        &http.Client{Timeout: 30 * time.Second},
	})
	if err != nil {
		fmt.Fprintf(stderr, "edifactconform error: %v\n", err)
		return 2
	}

	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		_, _ = io.WriteString(stdout, conformance.FormatText(rep))
	}

	if rep.Failed > 0 {
		return 1
	}
	return 0
}
