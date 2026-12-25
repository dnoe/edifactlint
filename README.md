# edifactlint

Zero-dependency UN/EDIFACT diagnostic CLI, Go envelope kernel (`pkg/envelope`), PII/price/rate redactor, local stdio MCP server, and open-source golden protocol conformance suite (`conformance` + `edifactconform`).

**[edifacthook.dev](https://edifacthook.dev)** (Live Loopback Inspector) · **[Protocol Docs](https://edifacthook.dev/docs)** · **[LLMs.txt](https://edifacthook.dev/llms.txt)**

## Install

```bash
brew install dnoe/tap/edifactlint
# or
go install github.com/dnoe/edifactlint/cmd/edifactlint@latest
go install github.com/dnoe/edifactlint/cmd/edifactconform@latest
```

## Subcommands (`edifactlint`)

```bash
# Parse UNA/UNB delimiters & ? escapes, verify UNB/UNG/UNH/UNT/UNE/UNZ counts, UNOA-UNOY charsets,
# GS1 GTIN/GLN/SSCC-18 Mod-10, ISO 6346 container check digits, DESADV CPS DAGs & BAPLIE LOC+147 cells
edifactlint check inbound_desadv.edi

# Pretty-print one segment per line (or --single-line stream)
edifactlint fmt inbound_desadv.edi

# Render DESADV CPS packing hierarchy ASCII tree or BAPLIE Bay-Row-Tier stowage summary
edifactlint tree inbound_desadv.edi
edifactlint tree stowage_baplie.edi

# Offline dictionary lookup for CONTRL error codes, ISO 6346 check digits, UNOA-UNOY charsets,
# automotive/3PL types (DELFOR/DELJIT/INSDES/PRODAT) & EANCOM qualifiers
edifactlint explain CONTRL:12
edifactlint explain MSCU1234567
edifactlint explain UNOA

# Scrub NAD/CTA/COM PII and PRI/MOA/ALC prices/rates while preserving byte offsets & check digits
edifactlint redact inbound_invoic.edi -o safe_fixture.edi

# Optional hosted translation & CONTRL/APERAK Ack API bridge (https://edifacthook.dev)
export EDIFACTHOOK_API_KEY="edf_live_..."
edifactlint parse inbound_desadv.edi --api --ack contrl
edifactlint parse terminal_codeco.edi --api --format dcsa
edifactlint generate canonical.json --api

# Model Context Protocol (stdio JSON-RPC 2.0) server for coding agents
edifactlint mcp
```

## GitHub Action (Offline CI/CD)

Validate UN/EDIFACT fixtures, EANCOM/SMDG test messages, and partner samples directly in GitHub Actions — **100% offline** inside the runner with **zero API keys** and **zero network egress** (payloads never leave your runner).

```yaml
name: Lint UN/EDIFACT
on: [push, pull_request]

jobs:
  edifactlint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dnoe/edifactlint@v0
        with:
          files: |
            fixtures/**/*.edi
            testdata/desadv.edi
```

- **PR annotations & Job Summary:** Emits inline `::error` / `::warning` annotations on failing files and publishes a Markdown results table to `$GITHUB_STEP_SUMMARY`.
- **Outputs:** `checked` (total files linted) and `failed` (number of failing files).

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `files` | Yes | — | Newline- or space-separated file paths, directories, or globs (`**` supported). |
| `extra-args` | No | `""` | Additional flags passed to `edifactlint check`. |
| `version` | No | `latest` | Release tag (e.g. `v0.2.5`), `latest`, or `source` to build from source. |

## Protocol Conformance Suite (`edifactconform` & `conformance`)

The `github.com/dnoe/edifactlint/conformance` package embeds 50+ golden UN/EDIFACT, Domain JSON, DCSA JSON, `CONTRL`, and `APERAK` protocol fixtures and can be run against:

1. **Live production (`edifacthook.dev` / `api.edifacthook.dev`) — zero secrets, zero mutations:**

```bash
# Zero-auth public smoke, SEO/OpenAPI discovery, 403 fail-closed checks, 401 auth checks, & /v1/demo/inspect golden checks:
edifactconform --base-url https://api.edifacthook.dev --web-url https://edifacthook.dev --profile public

# With your own sandbox key (100 units/mo free; zero-cost profiles consume 0 units):
export EDIFACTHOOK_API_KEY="edf_test_..."
edifactconform --profile zero-cost --strict-billing
edifactconform --profile all --strict-billing
```

2. **Any pending staging or local `edifacthookd` instance:**

```bash
edifactconform --base-url http://127.0.0.1:8080 --api-key "$EDIFACTHOOK_API_KEY" --profile all --require-auth --strict-billing
```

## Protocol Reference Guides (`edifacthook.dev/docs`)

- [Headless UN/EDIFACT API vs. Orderful, EdiNation & VANs](https://edifacthook.dev/docs/headless-edifact-api-vs-orderful-edination-vans)
- [UN/EDIFACT `CONTRL` (`UCI` / `UCM` / `UCS`) Error Codes](https://edifacthook.dev/docs/edifact-contrl-uci-ucm-ucs-error-codes)
- [`UNA` Service String & `?` Release-Character Escaping](https://edifacthook.dev/docs/edifact-una-service-string-and-release-character-escaping)
- [EDIFACT `DESADV` `CPS` Packing Hierarchy & GS1 SSCC-18](https://edifacthook.dev/docs/edifact-desadv-cps-packing-hierarchy-sscc-18)
- [EDIFACT `INVOIC` `MOA`, `TAX` & `ALC` VAT Reconciliation](https://edifacthook.dev/docs/edifact-invoic-moa-tax-alc-vat-reconciliation)
- [ISO 6346 Container Check Digit (`CODECO` & `BAPLIE`)](https://edifacthook.dev/docs/iso-6346-container-number-check-digit-codeco-baplie)
- [Ocean Container `CODECO`, `COARRI`, `BAPLIE` & DCSA JSON Pipeline](https://edifacthook.dev/docs/ocean-container-codeco-coarri-baplie-dcsa-pipeline)
- [Complete UN/EDIFACT Docs Index](https://edifacthook.dev/docs) · [LLMs.txt](https://edifacthook.dev/llms.txt)

## Free Local CLI & GitHub Action (`edifactlint`) vs. Hosted API (`edifacthook.dev`)

| Capability | `edifactlint` (MIT CLI / GitHub Action / MCP, `$0`) | [`edifacthook.dev`](https://edifacthook.dev) Hosted API |
| --- | --- | --- |
| Best for | Offline CI/CD linting (`dnoe/edifactlint@v0`), ISO 9735 validation, CPS/BAPLIE ASCII trees, `CONTRL` lookup, PII/price redaction & `edifactlint mcp` | Production EANCOM / SMDG / DCSA JSON translation, `CONTRL`/`APERAK` Ack generation & SMTP intake |
| Hosted Capabilities | Envelope, check-digit & local tree validation only | Strict Domain & DCSA JSON (`/v1/parse`), deterministic EDIFACT `/v1/generate`, standalone `/v1/ack`, `@in.edifacthook.dev` HMAC webhooks |
| Pricing & OEM Rights | `$0` (MIT open source) | `$0/mo` Sandbox (100 units/mo); `$39/mo` (`$390/yr`) Metered Pro (2,500 incl, single-org internal use); `$199/mo` (`$1,990/yr`) Platform / OEM (50,000 incl + `$0/yr` SaaS/OEM embedding) |

## Exit Codes (`edifactlint`)

- `0`: Valid envelope, check digits, and structural checks passed.
- `1`: Structural, `UNT01`/`UNZ01` count, `UNOA` charset, `CPS` DAG, `LOC+147` cell collision, GS1 Mod-10, or ISO 6346 check-digit errors detected.
- `2`: CLI usage/I/O error or `ERR_HEALTHCARE_PROHIBITED`.
- `3`: API spend cap reached (`429`) or invalid API key (`401`).

## Composable Webhook Pipeline & Related Tools

`edifactlint` and [`edifacthook.dev`](https://edifacthook.dev) are part of the [isomerica.net](https://isomerica.net) suite of single-purpose protocol and webhook tools:

- **Webhook Pipeline Mix-ins:** [`sievehook.dev`](https://sievehook.dev) / [`sievelint`](https://github.com/dnoe/sievelint) (JSONPath filtering, deduplication & HMAC verification) · [`maphook.dev`](https://maphook.dev) / [`maplint`](https://github.com/dnoe/maplint) (deterministic JSON-to-JSON schema mapping) · [`spoolhook.dev`](https://spoolhook.dev) / [`spoolctl`](https://github.com/dnoe/spoolctl) (durable webhook buffering, retries & replay)
- **EDI, Transport & Procurement:** [`x12hook.dev`](https://x12hook.dev) ([`x12lint`](https://github.com/dnoe/x12lint)) · [`cxmlhook.dev`](https://cxmlhook.dev) ([`cxmllint`](https://github.com/dnoe/cxmllint)) · [`as2hook.dev`](https://as2hook.dev) ([`as2send`](https://github.com/dnoe/as2send)) · [`zughook.dev`](https://zughook.dev)
- **Logistics, Industrial & Finance:** [`cargohook.dev`](https://cargohook.dev) ([`cargolint`](https://github.com/dnoe/cargolint)) · [`gpshook.dev`](https://gpshook.dev) ([`gpslint`](https://github.com/dnoe/gpslint)) · [`ocpphook.dev`](https://ocpphook.dev) ([`ocpplint`](https://github.com/dnoe/ocpplint)) · [`ledeshook.dev`](https://ledeshook.dev) ([`ledeslint`](https://github.com/dnoe/ledeslint)) · [`xerhook.dev`](https://xerhook.dev) ([`xerlint`](https://github.com/dnoe/xerlint))
