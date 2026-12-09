package conformance

import "embed"

// EmbeddedTestdata holds the golden protocol conformance corpus.
//
//go:embed all:testdata
var EmbeddedTestdata embed.FS
