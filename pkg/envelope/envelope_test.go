package envelope

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

func TestExtractDelimitersAndUNAComma(t *testing.T) {
	raw := []byte("\xEF\xBB\xBF\r\nUNA:+,? 'UNB+UNOC:3+BUYER:14+SUPPLIER:14+261209:1200+1'UNH+1+INVOIC:D:96A:UN'MOA+77:123,45'UNT+3+1'UNZ+1+1'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !ic.Delimiters.HasUNA || ic.Delimiters.DecMark != ',' {
		t.Fatalf("expected UNA with comma decMark, got %+v", ic.Delimiters)
	}
	if len(ic.Messages) != 1 || ic.Messages[0].MsgType != "INVOIC" {
		t.Fatalf("unexpected messages: %+v", ic.Messages)
	}
	moa := ic.Messages[0].Segments[1]
	val, err := ParseDecimalInt64(moa.CompVal(1, 1), ic.Delimiters.DecMark, 2)
	if err != nil || val != 12345 {
		t.Fatalf("expected 12345 minor units, got %d err=%v", val, err)
	}
}

func TestReleaseCharOddEvenEscaping(t *testing.T) {
	// Odd: ?' escapes apostrophe; Even: ??' emits literal ? and terminates segment!
	raw := []byte("UNA:+.? 'UNB+UNOC:3+A+B+261209:1200+1'UNH+1+ORDERS:D:96A:UN'FTX+AAI+++ACME?'S PART ??'UNT+3+1'UNZ+1+1'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	issues := Validate(ic)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues, got %+v", issues)
	}
	ftx := ic.Messages[0].Segments[1]
	if got := ftx.ElemVal(4); got != "ACME'S PART ?" {
		t.Fatalf("expected unescaped %q, got %q", "ACME'S PART ?", got)
	}
}

func TestUNOAAndCountsValidation(t *testing.T) {
	// Lowercase in UNOA + bad UNT01 + bad UNZ01
	raw := []byte("UNB+UNOA:1+ACME+PARTNER+261209:1200+REF1'UNH+1+ORDERS:D:96A:UN'FTX+AAI+++lowercase'UNT+99+1'UNZ+2+BADREF'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	issues := Validate(ic)
	codes := map[string]bool{}
	for _, iss := range issues {
		codes[iss.Code] = true
	}
	for _, want := range []string{"ERR_CHARSET_VIOLATION", "ERR_UNT_COUNT_MISMATCH", "ERR_UNZ_COUNT_MISMATCH", "ERR_UNZ_REF_MISMATCH"} {
		if !codes[want] {
			t.Errorf("expected issue %s, got %+v", want, issues)
		}
	}
}

func TestFunctionalGroupUNGUNE(t *testing.T) {
	raw := []byte("UNA:+.? 'UNB+UNOC:3+A+B+261209:1200+1'UNG+ORDERS+A+B+261209:1200+G1+UN+D:96A'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNE+1+G1'UNZ+1+1'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(ic.Groups) != 1 || len(ic.Groups[0].Messages) != 1 {
		t.Fatalf("expected 1 group with 1 message, got %+v", ic.Groups)
	}
	if issues := Validate(ic); len(issues) != 0 {
		t.Fatalf("expected 0 issues, got %+v", issues)
	}
}

func TestISO6346CheckDigit(t *testing.T) {
	// Known valid ISO 6346: CSQU3054383, MSCU1234561 -> check computed digit
	info, err := ValidateISO6346("CSQU3054383")
	if err != nil || !info.Valid {
		t.Fatalf("expected CSQU3054383 valid, got %+v err=%v", info, err)
	}
	cd, err := ComputeISO6346CheckDigit("MSCU123456")
	if err != nil {
		t.Fatalf("ComputeISO6346CheckDigit: %v", err)
	}
	info2, err := ValidateISO6346("MSCU123456" + string(cd))
	if err != nil || !info2.Valid {
		t.Fatalf("expected computed MSCU123456%c valid, got %+v", cd, info2)
	}
	bad, err := ValidateISO6346("MSCU1234569")
	if err == nil && bad.Valid {
		if cd != '9' {
			t.Fatalf("expected invalid check digit when mismatching")
		}
	}
}

func TestGS1CheckDigitsAndSSCC18(t *testing.T) {
	// 003761234500000018 or compute dynamically
	cd, err := ComputeGS1Mod10("00001234560000001")
	if err != nil {
		t.Fatalf("ComputeGS1Mod10: %v", err)
	}
	sscc := "00001234560000001" + string(cd)
	if norm, ok := ValidateSSCC18("00" + sscc); !ok || norm != sscc {
		t.Fatalf("expected valid SSCC18 %s, got norm=%s ok=%v", sscc, norm, ok)
	}
	if !ValidateGTIN("4006381333931") {
		t.Fatalf("expected GTIN-13 4006381333931 valid")
	}
	if !ValidateGLN("5412345000013") {
		t.Fatalf("expected GLN-13 5412345000013 valid")
	}
}

func TestDESADVCPSTreeAndOrphanCycle(t *testing.T) {
	cd, _ := ComputeGS1Mod10("37612345000000001")
	sscc := "37612345000000001" + string(cd)
	raw := []byte("UNA:+.? 'UNB+UNOC:3+S+B+261209:1200+1'UNH+1+DESADV:D:96A:UN'BGM+351+ASN1+9'CPS+1++3'GIN+BJ+" + sscc + "'CPS+2+1+1'LIN+1++4006381333931:EN'QTY+12:24:EA'UNT+8+1'UNZ+1+1'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	issues := Validate(ic)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues, got %+v", issues)
	}
	tree := BuildCPSTree(&ic.Messages[0])
	ascii := RenderCPSTreeASCII(&ic.Messages[0], tree)
	if !strings.Contains(ascii, "[CPS#1]") || !strings.Contains(ascii, "MOD10 OK") {
		t.Fatalf("unexpected ASCII tree:\n%s", ascii)
	}

	// Orphan + inverted level
	badRaw := []byte("UNB+UNOC:3+S+B+261209:1200+1'UNH+1+DESADV:D:96A:UN'CPS+1++1'CPS+2+1+3'CPS+3+99+1'UNT+5+1'UNZ+1+1'")
	badIC, _ := Parse(badRaw)
	badIssues := Validate(badIC)
	gotCodes := map[string]bool{}
	for _, iss := range badIssues {
		gotCodes[iss.Code] = true
	}
	if !gotCodes["ERR_CPS_ORPHAN_PARENT"] || !gotCodes["WARN_CPS_INVERTED_LEVEL"] {
		t.Fatalf("expected orphan and inverted level diagnostics, got %+v", badIssues)
	}
}

func TestBAPLIEStowageAndCollision(t *testing.T) {
	raw := []byte("UNB+UNOC:3+T+C+261209:1200+1'UNH+1+BAPLIE:D:13B:UN:SMDG31'LOC+147+0140282::5'EQD+CN+CSQU3054383+45G1'LOC+147+0140282::5'EQD+CN+CSQU3054383+45G1'UNT+6+1'UNZ+1+1'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	issues := Validate(ic)
	found := false
	for _, iss := range issues {
		if iss.Code == "ERR_BAPLIE_CELL_COLLISION" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ERR_BAPLIE_CELL_COLLISION, got %+v", issues)
	}
	ascii := RenderBAPLIEASCII(&ic.Messages[0])
	if !strings.Contains(ascii, "COLLISION") {
		t.Fatalf("expected COLLISION in ASCII bayplan:\n%s", ascii)
	}
}

func TestFormatAndRedactPreserveValidity(t *testing.T) {
	cd, _ := ComputeGS1Mod10("37612345000000001")
	sscc := "37612345000000001" + string(cd)
	raw := []byte("UNA:+.? 'UNB+UNOC:3+REALBUYER:14+REALSUPPLIER:14+261209:1200+1'UNH+1+DESADV:D:96A:UN'NAD+BY+5412345000013::9++ACME CORP+123 MAIN ST+LONDON++SW1A1AA+GB'CPS+1++3'GIN+BJ+" + sscc + "'EQD+CN+CSQU3054383+45G1'PRI+AAA:49.95'UNT+7+1'UNZ+1+1'")

	formatted, err := Format(raw, false)
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	if !bytes.Contains(formatted, []byte("\n")) {
		t.Fatalf("expected multiline formatted output")
	}
	single, err := Format(formatted, true)
	if err != nil {
		t.Fatalf("Format singleLine: %v", err)
	}
	if bytes.Contains(single, []byte("\n")) {
		t.Fatalf("expected no newlines in singleLine output")
	}

	redacted, err := Redact(raw)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	if bytes.Contains(redacted, []byte("ACME CORP")) || bytes.Contains(redacted, []byte("49.95")) || bytes.Contains(redacted, []byte("CSQU3054383")) {
		t.Fatalf("redacted output leaked sensitive data:\n%s", redacted)
	}
	icRed, err := Parse(redacted)
	if err != nil {
		t.Fatalf("Parse(redacted): %v", err)
	}
	if issues := Validate(icRed); len(issues) != 0 {
		t.Fatalf("expected redacted output to remain valid, got %+v\n%s", issues, redacted)
	}
}

func TestExplainDictionary(t *testing.T) {
	for _, q := range []string{"CONTRL:12", "CONTRL:37", "CSQU3054383", "UNOA", "45R1", "BAPLIE", "LOC+147"} {
		res, ok := Explain(q)
		if !ok || res.Title == "" || res.Description == "" {
			t.Errorf("Explain(%q) failed: ok=%v res=%+v", q, ok, res)
		}
	}
}

func TestLexerBoundsOnPathologicalPayloads(t *testing.T) {
	// >10 MiB payload
	oversize := make([]byte, (10<<20)+100)
	copy(oversize, "UNB+UNOC:3+A+B+261209:1200+1'")
	if _, err := Parse(oversize); err == nil {
		t.Fatalf("expected ErrLimitsExceeded on >10 MiB input")
	}

	// Many tiny segments (5 MiB of "FTX+AAI'")
	seg := []byte("FTX+AAI'")
	var buf bytes.Buffer
	buf.WriteString("UNB+UNOC:3+A+B+261209:1200+1'")
	for i := 0; i < 205_000; i++ {
		buf.Write(seg)
	}
	buf.WriteString("UNZ+0+1'")

	var m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m1)
	_, err := Parse(buf.Bytes())
	runtime.ReadMemStats(&m2)
	if err == nil {
		t.Fatalf("expected ErrLimitsExceeded on >200k segments")
	}
	if delta := m2.TotalAlloc - m1.TotalAlloc; delta > 64<<20 {
		t.Fatalf("excessive allocation %d bytes on pathological payload", delta)
	}
}

func FuzzParseAndRedact(f *testing.F) {
	f.Add([]byte("UNA:+.? 'UNB+UNOC:3+A+B+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNZ+1+1'"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		ic, err := Parse(data)
		if err != nil {
			return
		}
		_ = Validate(ic)
		_, _ = Format(data, false)
		_, _ = Redact(data)
	})
}
