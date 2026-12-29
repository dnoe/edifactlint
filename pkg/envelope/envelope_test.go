package envelope

import (
	"bytes"
	"fmt"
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
	for _, q := range []string{"CONTRL:12", "CONTRL:21", "CONTRL:28", "CONTRL:29", "CSQU3054383", "UNOA", "45R1", "BAPLIE", "LOC+147", "REMADV", "PRICAT", "INVRPT", "SLSRPT", "DELFOR", "DELJIT", "INSDES", "PRODAT", "SCC", "SEQ", "UCF", "ERC", "4006381333931", "5412345000013"} {
		res, ok := Explain(q)
		if !ok || res.Title == "" || res.Description == "" {
			t.Errorf("Explain(%q) failed: ok=%v res=%+v", q, ok, res)
		}
	}
	if _, ok := Explain("CONTRL:44"); ok {
		t.Fatalf("did not expect non-existent CONTRL:44 to exist in dictionary")
	}
	if res, ok := Explain("4006381333932"); !ok || res.Category != "gs1_gtin_gln" || res.Details["valid"] != "false" || res.Details["expected_check_digit"] != "1" {
		t.Fatalf("expected invalid GTIN-13 lookup to report expected check digit 1, got ok=%v res=%+v", ok, res)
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
		red, rerr := Redact(data)
		if rerr == nil {
			if _, perr := ParseAll(red); perr != nil {
				t.Fatalf("ParseAll(Redact(data)) failed: %v\nin=%q\nred=%q", perr, string(data), string(red))
			}
		}
	})
}

func TestNITCWDRedactComprehensive(t *testing.T) {
	// 1. Custom UNA with disabled release char and '~' as SegTerm must re-parse cleanly.
	customUNA := []byte("UNA:+.  ~UNB+UNOC:3+S1234+R5678+261209:1200+1~UNH+1+ORDERS:D:96A:UN~BGM+220+PO999+9~NAD+BY+12345++山田太郎:François Müller~FII+OR+DE89370400440532013000+COBADEFFYYY~COM+a@b.de:EM+49123:TE+49456:FY~UNT+5+1~UNZ+1+1~")
	red, err := Redact(customUNA)
	if err != nil {
		t.Fatalf("Redact customUNA failed: %v", err)
	}
	if _, err := ParseAll(red); err != nil {
		t.Fatalf("ParseAll(redacted customUNA) failed: %v\nred=%q", err, string(red))
	}
	for _, leak := range []string{"山田太郎", "François", "Müller", "DE89370400440532013000", "COBADEFFY", "49123", "49456"} {
		if strings.Contains(string(red), leak) {
			t.Fatalf("redacted output leaked %q: %s", leak, string(red))
		}
	}

	// 2. UNA-less comma decimal INVOIC preserves ',' and passes Validate with 0 issues.
	invoic := []byte("UNB+UNOC:3+SELLER+BUYER+261209:1200+1'UNH+1+INVOIC:D:96A:UN'BGM+380+INV-2026-1+9'CUX+2:EUR:4'LIN+1++4006381333931:EN'QTY+47:2:PCE'PRI+AAA:50,00'MOA+203:100,00'TAX+7+VAT+++:::19,00+S'UNS+S'MOA+79:100,00'MOA+125:100,00'MOA+176:19,00'MOA+77:119,00'UNT+14+1'UNZ+1+1'")
	redInv, err := Redact(invoic)
	if err != nil {
		t.Fatalf("Redact invoic failed: %v", err)
	}
	if !strings.Contains(string(redInv), "MOA+77:000,00'") {
		t.Fatalf("expected comma decimal preserved and zeroed in INVOIC, got: %s", string(redInv))
	}
	icInv, err := Parse(redInv)
	if err != nil {
		t.Fatalf("Parse redacted invoic failed: %v", err)
	}
	for _, iss := range Validate(icInv) {
		if strings.Contains(iss.Code, "IMBALANCE") {
			t.Fatalf("unexpected imbalance on redacted INVOIC: %+v", iss)
		}
	}
}

func TestNIT474FramingAndLexerEdgeCases(t *testing.T) {
	// 1. UNA[6] == ' ' (no release character active) must preserve spaces verbatim.
	raw := []byte("UNA:+.  'UNB+UNOA:3+S:14+R:ZZZ+261209:1200+1'UNH+1+ORDERS:D:96A:UN'FTX+AAI+++HELLO WORLD 'UNT+3+1'UNZ+1+1'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatalf("UNA space release char parse failed: %v", err)
	}
	if ic.Delimiters.HasRelChar() {
		t.Fatalf("expected HasRelChar()=false for UNA[6]==' '")
	}
	if got := ic.Messages[0].Segments[1].ElemVal(4); got != "HELLO WORLD " {
		t.Fatalf("expected %q verbatim, got %q", "HELLO WORLD ", got)
	}
	if ic.SenderQual != "14" || ic.ReceiverQual != "ZZZ" {
		t.Fatalf("expected S002/S003 quals 14/ZZZ, got %q/%q", ic.SenderQual, ic.ReceiverQual)
	}

	// 2. Omitted UNA + v4 4-component S001 (UNOY:4::6) sets SyntaxVer=="4" and RepSep=='*'.
	d, _, err := ExtractDelimiters([]byte("UNB+UNOY:4::6+S+R+20261209:1200+1'UNZ+0+1'"))
	if err != nil {
		t.Fatalf("ExtractDelimiters v4 failed: %v", err)
	}
	if d.SyntaxVer != "4" || d.RepSep != '*' {
		t.Fatalf("expected SyntaxVer=4 RepSep='*', got ver=%q rep=%q", d.SyntaxVer, d.RepSep)
	}

	// 3. Delimiter collisions (RepSep colliding with ElemSep, CR/LF delimiter, whitespace/non-alpha tag).
	for _, bad := range [][]byte{
		[]byte("UNA:+.*+'UNB+UNOC:4+S+R+20261209:1200+1'UNZ+0+1'"),
		[]byte("UNA:+.?\n'UNB+UNOC:3+S+R+261209:1200+1'UNZ+0+1'"),
		[]byte("UNA:+.? 'UNB+UNOC:3+S+R+261209:1200+1'UNH +1+ORDERS:D:96A:UN'UNT+2+1'UNZ+1+1'"),
		[]byte("UNA:+.? 'UNB+UNOC:3+S+R+261209:1200+1'$$$+1'UNZ+0+1'"),
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("expected error for malformed framing %q", bad)
		}
	}

	// 4. Duplicate/unclosed UNB before UNZ finalizes open interchange so Validate flags ERR_MISSING_UNZ.
	dupUNB := []byte("UNB+UNOC:3+S1+R1+261209:1200+1'UNH+1+ORDERS:D:96A:UN'UNT+2+1'UNB+UNOC:3+S2+R2+261209:1201+2'UNZ+0+2'")
	ics, err := ParseAll(dupUNB)
	if err != nil {
		t.Fatalf("ParseAll dup UNB failed: %v", err)
	}
	if len(ics) != 2 {
		t.Fatalf("expected 2 interchanges, got %d", len(ics))
	}
	issues1 := Validate(ics[0])
	foundMissingUNZ := false
	for _, iss := range issues1 {
		if iss.Code == "ERR_MISSING_UNZ" && iss.CONTRLCode == "4" {
			foundMissingUNZ = true
		}
	}
	if !foundMissingUNZ {
		t.Fatalf("expected ERR_MISSING_UNZ (CONTRLCode 4) on first unclosed interchange, got %+v", issues1)
	}
}

func TestNIT476ValidationRules(t *testing.T) {
	// 1. INVOIC header ALC vs MOA+125 imbalance + line ALC separation.
	invoicBad := []byte("UNA:+.? 'UNB+UNOC:3+S+R+261209:1200+1'UNH+1+INVOIC:D:96A:UN'BGM+380+I1+9'ALC+C++++FREIGHT'MOA+8:25.00'LIN+1++4006381333931:EN'QTY+47:1:PCE'MOA+203:100.00'UNS+S'MOA+79:100.00'MOA+125:100.00'MOA+176:0.00'MOA+77:100.00'UNT+13+1'UNZ+1+1'")
	icInv, err := Parse(invoicBad)
	if err != nil {
		t.Fatalf("Parse invoicBad: %v", err)
	}
	hasImbalance := false
	for _, iss := range Validate(icInv) {
		if iss.Code == "WARN_INVOIC_MOA_IMBALANCE" && strings.Contains(iss.Message, "MOA+125") {
			hasImbalance = true
		}
	}
	if !hasImbalance {
		t.Fatalf("expected WARN_INVOIC_MOA_IMBALANCE for header ALC vs MOA+125, got %+v", Validate(icInv))
	}

	// Valid header ALC + MOA+125 = 125.00 must produce 0 issues.
	invoicGood := []byte("UNA:+.? 'UNB+UNOC:3+S+R+261209:1200+1'UNH+1+INVOIC:D:96A:UN'BGM+380+I1+9'ALC+C++++FREIGHT'MOA+8:25.00'LIN+1++4006381333931:EN'QTY+47:1:PCE'MOA+203:100.00'UNS+S'MOA+79:100.00'MOA+125:125.00'MOA+176:25.00'MOA+77:150.00'UNT+13+1'UNZ+1+1'")
	icInvGood, _ := Parse(invoicGood)
	if iss := Validate(icInvGood); len(iss) != 0 {
		t.Fatalf("expected 0 issues for valid INVOIC with header ALC, got %+v", iss)
	}

	// 2. Strict UNOA/UNOB charsets + custom UNA composite without false positive + lowercase raw tag.
	unoaB := []byte("UNA^|.? 'UNB|UNOA^3|S|R|261209^1200|1'UNH|1|ORDERS^D^96A^UN'FTX|AAI|||HELLO!WORLD'unt|3|1'UNZ|1|1'")
	icUNOA, err := Parse(unoaB)
	if err != nil {
		t.Fatalf("Parse UNOA custom UNA: %v", err)
	}
	unoaIss := Validate(icUNOA)
	charsetViolations := 0
	for _, iss := range unoaIss {
		if iss.Code == "ERR_CHARSET_VIOLATION" {
			charsetViolations++
		}
	}
	if charsetViolations < 2 {
		t.Fatalf("expected >=2 UNOA violations (Level-B '!' and lowercase 'unt'), got %+v", unoaIss)
	}

	// Valid UNOA with custom UNA '^' composite sep (on UNOC UNH/UNT) must have 0 ERR_CHARSET_VIOLATION.
	unoaCustomOK := []byte("UNA^|.? 'UNB|UNOA^3|BUYER^14|SUPPLIER^14|261209^1200|1'UNH|1|ORDERS^D^96A^UN'FTX|AAI|||VALID TEXT 123'UNT|3|1'UNZ|1|1'")
	icCustomOK, _ := Parse(unoaCustomOK)
	for _, iss := range Validate(icCustomOK) {
		if iss.Code == "ERR_CHARSET_VIOLATION" {
			t.Fatalf("unexpected UNOA false positive on custom UNA composite: %+v", iss)
		}
	}

	// UNOB rejects control chars and '$' while allowing lowercase and '!'.
	unobBad := []byte("UNB+UNOB:3+S+R+261209:1200+1'UNH+1+ORDERS:D:96A:UN'FTX+AAI+++ok! $bad'UNT+3+1'UNZ+1+1'")
	icUNOB, _ := Parse(unobBad)
	foundUNOBErr := false
	for _, iss := range Validate(icUNOB) {
		if iss.Code == "ERR_CHARSET_VIOLATION" {
			foundUNOBErr = true
		}
	}
	if !foundUNOBErr {
		t.Fatalf("expected ERR_CHARSET_VIOLATION for '$' in UNOB")
	}

	// 3. ISO 6346 category check ('A' invalid) and contiguous format.
	cdA, err := ComputeISO6346CheckDigit("MSKA123456")
	if err == nil {
		if _, err2 := ValidateISO6346("MSKA123456" + string(cdA)); err2 == nil {
			t.Fatalf("expected error for invalid ISO 6346 category 'A'")
		}
	}
	if _, err := ValidateISO6346("CSQU 305438-3"); err == nil {
		t.Fatalf("expected error for non-contiguous ISO 6346 container ID")
	}

	// 4. BAPLIE invalid bay/tier + 40ft bay 002 vs 20ft bay 001 collision.
	for _, badCoord := range []string{"0000282", "0140200", "0140281"} {
		if _, err := ParseBayRowTier(badCoord); err == nil {
			t.Errorf("expected error for invalid BAPLIE coord %q", badCoord)
		}
	}
	baplieOverlap := []byte("UNB+UNOC:3+T+C+261209:1200+1'UNH+1+BAPLIE:D:13B:UN:SMDG31'LOC+147+0020282::5'EQD+CN+CSQU3054383+45G1'LOC+147+0010282::5'EQD+CN+MSCU1234566+22G1'UNT+6+1'UNZ+1+1'")
	icBap, _ := Parse(baplieOverlap)
	hasOverlap := false
	for _, iss := range Validate(icBap) {
		if iss.Code == "ERR_BAPLIE_CELL_COLLISION" {
			hasOverlap = true
		}
	}
	if !hasOverlap {
		t.Fatalf("expected ERR_BAPLIE_CELL_COLLISION for 40ft bay 002 overlapping 20ft bay 001")
	}

	// 5. Duplicate UNH01 detection.
	dupMsg := []byte("UNB+UNOC:3+S+R+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+P1+9'UNT+3+1'UNH+1+ORDERS:D:96A:UN'BGM+220+P2+9'UNT+3+1'UNZ+2+1'")
	icDupMsg, _ := Parse(dupMsg)
	hasDupUNH := false
	for _, iss := range Validate(icDupMsg) {
		if iss.Code == "ERR_DUPLICATE_UNH_REF" && iss.CONTRLCode == "26" {
			hasDupUNH = true
		}
	}
	if !hasDupUNH {
		t.Fatalf("expected ERR_DUPLICATE_UNH_REF (CONTRLCode 26)")
	}
}

func TestNIT478RedactFidelity(t *testing.T) {
	// Single-line UNOB COM + RFF with C506.1156 + Syntax v4 repeating MOA/FTX + PCD/RTE/CUX rates.
	raw := []byte("UNA:+.?*'UNB+UNOC:4+REALBUYER:14+REALSUPPLIER:14+20261209:1200+1'UNH+1+ORDERS:D:96A:UN'RFF+ON:PO12345:00010:V2'COM+JOHN.SMITH@EXAMPLE.COM:EM'CUX+2:EUR:4+3:USD:11+1.0854'PCD+3:12.5'RTE+1:45.25'MOA+203:100.00*203:250.50'FTX+AAI+++FIRST NOTE*SECOND NOTE'UNT+9+1'UNZ+1+1'")
	redacted, err := Redact(raw)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if bytes.Contains(redacted, []byte("\n")) {
		t.Fatalf("expected single-line redaction output to preserve single-line offsets, got:\n%s", redacted)
	}
	if len(redacted) != len(raw) {
		t.Fatalf("expected exact byte length %d, got %d:\n%s", len(raw), len(redacted), redacted)
	}
	s := string(redacted)
	if strings.Contains(s, "redacted@example.invalid") || strings.Contains(s, "JOHN.SMITH") {
		t.Fatalf("unexpected COM redaction value: %s", s)
	}
	if !strings.Contains(s, "XXXX.XXXXX@XXXXXXX.XXX:EM") {
		t.Fatalf("expected uppercase-safe COM mask, got: %s", s)
	}
	if !strings.Contains(s, "RFF+ON:XX99999:00010:V2'") {
		t.Fatalf("expected RFF C506 components 3..5 preserved, got: %s", s)
	}
	if !strings.Contains(s, "MOA+203:000.00*203:000.00'") {
		t.Fatalf("expected Syntax v4 repeating MOA preserved and redacted, got: %s", s)
	}
	if !strings.Contains(s, "FTX+AAI+++XXXXX XXXX*XXXXXX XXXX'") {
		t.Fatalf("expected Syntax v4 repeating FTX preserved and redacted, got: %s", s)
	}
	if strings.Contains(s, "1.0854") || strings.Contains(s, "12.5") || strings.Contains(s, "45.25") {
		t.Fatalf("expected CUX/PCD/RTE numeric rates redacted, got: %s", s)
	}
	icRed, err := Parse(redacted)
	if err != nil {
		t.Fatalf("Parse(redacted): %v", err)
	}
	if iss := Validate(icRed); len(iss) != 0 {
		t.Fatalf("expected 0 validation errors on redacted output, got %+v", iss)
	}
}

func TestNIT640RedactFramingRoutingSSCCAndISO6346R(t *testing.T) {
	cdR, err := ComputeISO6346CheckDigit("MSKR123456")
	if err != nil {
		t.Fatal(err)
	}
	contR := "MSKR123456" + string(cdR)

	cd1, err := ComputeGS1Mod10("31234567890123456")
	if err != nil {
		t.Fatal(err)
	}
	ssccStart := "0031234567890123456" + string(cd1)
	cd2, err := ComputeGS1Mod10("31234567890123499")
	if err != nil {
		t.Fatal(err)
	}
	ssccEnd := "0031234567890123499" + string(cd2)

	raw := []byte("UNA:+.? 'UNB+UNOC:3+SECRET_SND:14:ROUTEA1+SECRET_RCV:14:ROUTEB2:SUB99+261209:1200+1+PASS?'WORD:AA'UNG+DESADV+GRP_SND:ZZ:GROUT1+GRP_RCV:ZZ:GROUT2+261209:1200+1+UN+D:96A'UNH+1+DESADV:D:96A:UN'BGM+351+ASN1+9'GIN+BJ+" + ssccStart + ":" + ssccEnd + "'EQD+CN+" + contR + "+22G1'UNT+5+1'UNE+1+1'UNZ+1+1'")

	redacted, err := Redact(raw)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	s := string(redacted)
	for _, secret := range []string{"PASS", "WORD", "ROUTEA1", "ROUTEB2", "SUB99", "GROUT1", "GROUT2", ssccStart, ssccEnd, contR} {
		if strings.Contains(s, secret) {
			t.Fatalf("redacted output leaked sensitive token %q:\n%s", secret, s)
		}
	}
	if !strings.Contains(s, "XXXX?'XXXX:AA'") {
		t.Fatalf("expected UNB S005 escaped password preserving qualifier AA, got:\n%s", s)
	}
	if !strings.Contains(s, "REDR") {
		t.Fatalf("expected category 'R' preserved in redacted ISO 6346 ID, got:\n%s", s)
	}
	ics, err := ParseAll(redacted)
	if err != nil || len(ics) != 1 {
		t.Fatalf("ParseAll(redacted) failed: err=%v len=%d\n%s", err, len(ics), s)
	}
	if iss := Validate(ics[0]); len(iss) != 0 {
		t.Fatalf("expected 0 validation errors after redaction, got %+v", iss)
	}
	for _, seg := range ics[0].Segments {
		if seg.Tag == "GIN" {
			gotStart := seg.CompVal(2, 0)
			gotEnd := seg.CompVal(2, 1)
			if _, ok := ValidateSSCC18(gotStart); !ok {
				t.Fatalf("redacted start SSCC invalid: %q", gotStart)
			}
			if _, ok := ValidateSSCC18(gotEnd); !ok {
				t.Fatalf("redacted end SSCC invalid: %q", gotEnd)
			}
			if gotStart == ssccStart || gotEnd == ssccEnd {
				t.Fatalf("SSCC not scrubbed: start=%q end=%q", gotStart, gotEnd)
			}
		}
		if seg.Tag == "EQD" {
			info, err := ValidateISO6346(seg.CompVal(2, 0))
			if err != nil || !info.Valid || info.Category != 'R' {
				t.Fatalf("redacted EQD container invalid or lost category R: %+v err=%v", info, err)
			}
		}
	}

	// Also verify single-component UNB S005 password with escaped segment terminator.
	singlePW := []byte("UNB+UNOA:1+SND:14+RCV:14+261209:1200+1+PASS?'WORD'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNZ+1+1'")
	redPW, err := Redact(singlePW)
	if err != nil {
		t.Fatalf("Redact singlePW failed: %v", err)
	}
	if !strings.Contains(string(redPW), "+XXXX?'XXXX'UNH") {
		t.Fatalf("expected escaped single-component S005 password, got %s", redPW)
	}
	if icsPW, err := ParseAll(redPW); err != nil || len(icsPW) != 1 || len(Validate(icsPW[0])) != 0 {
		t.Fatalf("expected clean ParseAll+Validate on singlePW, err=%v ics=%d", err, len(icsPW))
	}
}

func TestISO9735ProtocolComplianceExtensions(t *testing.T) {
	// 1. Syntax v3 with non-space UNA5 ('*') must NOT split data on '*' and should emit WARN_UNA_RESERVED_REPSEP.
	rawV3Star := []byte("UNA:+.?*'UNB+UNOC:3+A+B+261209:1200+1'UNH+1+ORDERS:D:96A:UN'FTX+AAI+++2*4 LUMBER'UNT+3+1'UNZ+1+1'")
	icV3, err := Parse(rawV3Star)
	if err != nil {
		t.Fatalf("Parse rawV3Star failed: %v", err)
	}
	if got := icV3.Messages[0].Segments[1].ElemVal(4); got != "2*4 LUMBER" {
		t.Fatalf("expected 2*4 LUMBER preserved in Syntax v3, got %q", got)
	}
	issV3 := Validate(icV3)
	foundUNA5Warn := false
	for _, iss := range issV3 {
		if iss.Severity == "warning" && iss.Code == "WARN_UNA_RESERVED_REPSEP" && iss.CONTRLCode == "1" {
			foundUNA5Warn = true
		}
		if iss.Severity == "error" {
			t.Fatalf("unexpected error for rawV3Star: %+v", iss)
		}
	}
	if !foundUNA5Warn {
		t.Fatalf("expected WARN_UNA_RESERVED_REPSEP warning, got %+v", issV3)
	}

	// 2. UNOW:4 UTF-8 passes; invalid SyntaxVer emits CONTRL 2; missing SyntaxVer emits CONTRL 13.
	rawUNOWValid := []byte("UNA:+.?*~UNB+UNOW:4+A+B+20261209:1200+1~UNH+1+ORDERS:D:96A:UN~FTX+AAI+++CAFE\xc3\x89~UNT+3+1~UNZ+1+1~")
	icUNOW, err := Parse(rawUNOWValid)
	if err != nil {
		t.Fatalf("Parse rawUNOWValid failed: %v", err)
	}
	if iss := Validate(icUNOW); len(iss) != 0 {
		t.Fatalf("expected 0 issues for UNOW:4 UTF-8, got %+v", iss)
	}

	icBadVer, err := Parse([]byte("UNB+UNOC:9+A+B+261209:1200+1'UNZ+0+1'"))
	if err != nil {
		t.Fatal(err)
	}
	hasBadVer := false
	for _, iss := range Validate(icBadVer) {
		if iss.Code == "ERR_INVALID_SYNTAX_VER" && iss.CONTRLCode == "2" {
			hasBadVer = true
		}
	}
	if !hasBadVer {
		t.Fatalf("expected ERR_INVALID_SYNTAX_VER CONTRL 2")
	}

	icMissVer, err := Parse([]byte("UNB+UNOC+A+B+261209:1200+1'UNZ+0+1'"))
	if err != nil {
		t.Fatal(err)
	}
	hasMissVer := false
	for _, iss := range Validate(icMissVer) {
		if iss.Code == "ERR_MISSING_SYNTAX_VER" && iss.CONTRLCode == "13" {
			hasMissVer = true
		}
	}
	if !hasMissVer {
		t.Fatalf("expected ERR_MISSING_SYNTAX_VER CONTRL 13")
	}

	// 3. Mixed UNG..UNE and ungrouped UNH..UNT emits ERR_MIXED_GROUPS_AND_MESSAGES (CONTRL 30).
	rawMixed := []byte("UNB+UNOC:3+A+B+261209:1200+1'UNG+ORDERS+A+B+261209:1200+G1+UN+D:96A'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNE+1+G1'UNH+2+ORDERS:D:96A:UN'BGM+220+PO2+9'UNT+3+2'UNZ+2+1'")
	icMixed, err := Parse(rawMixed)
	if err != nil {
		t.Fatal(err)
	}
	hasMixed, hasUNZCount := false, false
	for _, iss := range Validate(icMixed) {
		if iss.Code == "ERR_MIXED_GROUPS_AND_MESSAGES" && iss.CONTRLCode == "30" {
			hasMixed = true
		}
		if iss.Code == "ERR_UNZ_COUNT_MISMATCH" {
			hasUNZCount = true
		}
	}
	if !hasMixed || !hasUNZCount {
		t.Fatalf("expected mixed groups error and UNZ count mismatch, got %+v", Validate(icMixed))
	}

	// 4. Multi-container VERMAS: TNE:0.004 valid for container 1, missing VGM flagged on container 2.
	rawVermas := []byte("UNB+UNOC:3+S+R+261209:1200+1'UNH+1+VERMAS:D:16B:UN'BGM+749+V1+9'EQD+CN+CSQU3054383+45G1'MEA+AAE+VGM+TNE:0.004'EQD+CN+MSCU1234566+22G1'UNT+6+1'UNZ+1+1'")
	icVermas, err := Parse(rawVermas)
	if err != nil {
		t.Fatal(err)
	}
	vIssues := Validate(icVermas)
	if len(vIssues) != 1 || vIssues[0].Code != "ERR_VERMAS_MISSING_VGM" || vIssues[0].BadValue != "MSCU1234566" || vIssues[0].SegmentPos != 5 {
		t.Fatalf("expected ERR_VERMAS_MISSING_VGM on container 2 at seg 5, got %+v", vIssues)
	}

	// 5. BAPLIE non-ISO LOC+147::87 allowed without error, and RenderBAPLIEASCII catches 40ft/20ft collision.
	rawBapNonISO := []byte("UNB+UNOC:3+T+C+261209:1200+1'UNH+1+BAPLIE:D:13B:UN:SMDG31'LOC+147+DECKA1::87'EQD+CN+CSQU3054383+45G1'UNT+4+1'UNZ+1+1'")
	icBapNonISO, err := Parse(rawBapNonISO)
	if err != nil {
		t.Fatal(err)
	}
	if iss := Validate(icBapNonISO); len(iss) != 0 {
		t.Fatalf("expected non-ISO LOC+147::87 to validate cleanly, got %+v", iss)
	}
	rawBap4020 := []byte("UNB+UNOC:3+T+C+261209:1200+1'UNH+1+BAPLIE:D:13B:UN:SMDG31'LOC+147+0140282::5'EQD+CN+CSQU3054383+45G1'LOC+147+0130282::5'EQD+CN+MSCU1234566+22G1'UNT+6+1'UNZ+1+1'")
	icBap4020, err := Parse(rawBap4020)
	if err != nil {
		t.Fatal(err)
	}
	ascii := RenderBAPLIEASCII(&icBap4020.Messages[0])
	if !strings.Contains(ascii, "[COLLISION") {
		t.Fatalf("expected RenderBAPLIEASCII to detect 40ft/20ft collision, got:\n%s", ascii)
	}

	// 6. INVOIC header ALC with MOA+23 (charge) and MOA+204 (allowance) reconciles cleanly against MOA+125.
	rawInvALC := []byte("UNA:+.? 'UNB+UNOC:3+S+R+261209:1200+1'UNH+1+INVOIC:D:96A:UN'BGM+380+I1+9'ALC+C++++FREIGHT'MOA+23:25.00'ALC+A++++DISC'MOA+204:10.00'LIN+1++4006381333931:EN'QTY+47:1:PCE'MOA+203:100.00'UNS+S'MOA+79:100.00'MOA+125:115.00'MOA+176:0.00'MOA+77:115.00'UNT+15+1'UNZ+1+1'")
	icInvALC, err := Parse(rawInvALC)
	if err != nil {
		t.Fatal(err)
	}
	if iss := Validate(icInvALC); len(iss) != 0 {
		t.Fatalf("expected INVOIC MOA+23/MOA+204 ALC reconciliation clean, got %+v", iss)
	}
}

func buildBAPLIE10kPayload() []byte {
	var b strings.Builder
	b.Grow(10000 * 64)
	b.WriteString("UNA:+.? 'UNB+UNOC:3+TERMINAL:14+CARRIER:14+261209:1200+B10K'UNH+1+BAPLIE:D:13B:UN:SMDG31'BGM+BAPLIE+BP10K+9'")
	segCount := 2 // UNH, BGM
	for i := 0; i < 10000; i++ {
		bay := (i/100)*2 + 1
		row := (i/10)%10 + 1
		tier := (i%10)*2 + 2
		fmt.Fprintf(&b, "LOC+147+%03d%02d%02d::5'MEA+AAE+AET+KGM:24200'EQD+CN+CSQU3054383+45G1'", bay, row, tier)
		segCount += 3
	}
	segCount++ // UNT
	fmt.Fprintf(&b, "UNT+%d+1'UNZ+1+B10K'", segCount)
	return []byte(b.String())
}

func TestNIT643MsgSegmentsSubsliceAndAllMessages(t *testing.T) {
	raw := []byte(
		"UNA:+.? '" +
			"UNB+UNOC:3+S:14+R:14+261209:1200+IC1'" +
			"UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'" +
			"UNH+2+ORDERS:D:96A:UN'BGM+220+PO2+9'UNT+3+2'" +
			"UNZ+2+IC1'",
	)
	ic, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(ic.Messages) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(ic.Messages))
	}
	if len(ic.Messages[0].Segments) != 3 || cap(ic.Messages[0].Segments) != 3 {
		t.Fatalf("expected 3-index full-slice len=3 cap=3, got len=%d cap=%d", len(ic.Messages[0].Segments), cap(ic.Messages[0].Segments))
	}
	if ic.Messages[0].UNH.MsgPos != 1 || ic.Messages[0].UNT == nil || ic.Messages[0].UNT.MsgPos != 3 {
		t.Fatalf("unexpected UNH/UNT MsgPos: UNH=%+v UNT=%+v", ic.Messages[0].UNH, ic.Messages[0].UNT)
	}
	// Appending to msg[0].Segments must NOT clobber msg[1].Segments[0]
	origTag := ic.Messages[1].Segments[0].Tag
	_ = append(ic.Messages[0].Segments, Segment{Tag: "ZZZ"})
	if ic.Messages[1].Segments[0].Tag != origTag {
		t.Fatalf("appending to msg[0].Segments clobbered msg[1].Segments[0]: %q != %q", ic.Messages[1].Segments[0].Tag, origTag)
	}

	// Grouped messages + AllMessages capacity & order
	rawGrouped := []byte(
		"UNA:+.? '" +
			"UNB+UNOC:3+S+R+261209:1200+IC2'" +
			"UNG+ORDERS+S+R+261209:1200+G1+UN+D:96A'" +
			"UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'" +
			"UNH+2+ORDERS:D:96A:UN'BGM+220+PO2+9'UNT+3+2'" +
			"UNE+2+G1'" +
			"UNZ+1+IC2'",
	)
	icG, err := Parse(rawGrouped)
	if err != nil {
		t.Fatal(err)
	}
	msgs := icG.AllMessages()
	if len(msgs) != 2 || cap(msgs) != 2 {
		t.Fatalf("expected AllMessages len=2 cap=2, got len=%d cap=%d", len(msgs), cap(msgs))
	}
	if msgs[0].MsgRef != "1" || msgs[1].MsgRef != "2" || msgs[1].Segments[1].MsgPos != 2 {
		t.Fatalf("unexpected grouped AllMessages result: %+v", msgs)
	}
}

func BenchmarkParseBAPLIE10k(b *testing.B) {
	payload := buildBAPLIE10kPayload()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ic, err := Parse(payload)
		if err != nil {
			b.Fatal(err)
		}
		if len(ic.Messages) != 1 || len(ic.Messages[0].Segments) != 30003 {
			b.Fatalf("unexpected segment count: %d", len(ic.Messages[0].Segments))
		}
	}
}

func TestNIT839FramingByteLenConcatUNAAndAllMessagesOrder(t *testing.T) {
	// 1. Unclosed UNH terminated by UNZ, UNE, UNG, and next UNH must record accurate non-zero EndOffset and ByteLen.
	unclosedCases := []struct {
		name string
		raw  string
	}{
		{"closed_by_UNZ", "UNB+UNOC:3+S+R+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNZ+1+1'"},
		{"closed_by_UNH", "UNB+UNOC:3+S+R+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNH+2+ORDERS:D:96A:UN'BGM+220+PO2+9'UNT+3+2'UNZ+2+1'"},
		{"closed_by_UNE", "UNB+UNOC:3+S+R+261209:1200+1'UNG+ORDERS+S+R+261209:1200+G1+UN+D:96A'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNE+1+G1'UNZ+1+1'"},
		{"closed_by_UNG", "UNB+UNOC:3+S+R+261209:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNG+ORDERS+S+R+261209:1200+G1+UN+D:96A'UNH+2+ORDERS:D:96A:UN'BGM+220+PO2+9'UNT+3+2'UNE+1+G1'UNZ+1+1'"},
	}
	for _, tc := range unclosedCases {
		ic, err := Parse([]byte(tc.raw))
		if err != nil {
			t.Fatalf("%s: Parse failed: %v", tc.name, err)
		}
		msgs := ic.AllMessages()
		if len(msgs) == 0 {
			t.Fatalf("%s: expected >=1 message", tc.name)
		}
		want := len("UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'")
		if msgs[0].ByteLen != want || msgs[0].EndOffset <= msgs[0].StartOffset {
			t.Fatalf("%s: got ByteLen=%d (EndOffset=%d StartOffset=%d), want ByteLen=%d",
				tc.name, msgs[0].ByteLen, msgs[0].EndOffset, msgs[0].StartOffset, want)
		}
	}

	// 2. Concatenated UNA after missing UNZ parses into 2 interchanges cleanly.
	concatUNA := []byte("UNB+UNOC:3+S1+R1+261209:1200+1'UNH+1+ORDERS:D:96A:UN'UNT+2+1'UNA^|.? ~UNB|UNOY^4|S2|R2|20261209^1200|2~UNH|2|ORDERS^D^96A^UN~UNT|2|2~UNZ|1|2~")
	ics, err := ParseAll(concatUNA)
	if err != nil || len(ics) != 2 {
		t.Fatalf("ParseAll concatUNA failed: err=%v len=%d", err, len(ics))
	}
	hasMissingUNZ := false
	for _, iss := range Validate(ics[0]) {
		if iss.Code == "ERR_MISSING_UNZ" && iss.CONTRLCode == "4" {
			hasMissingUNZ = true
		}
	}
	if !hasMissingUNZ {
		t.Fatalf("expected ERR_MISSING_UNZ CONTRLCode 4 on first interchange, got %+v", Validate(ics[0]))
	}
	if ics[1].Delimiters.ElemSep != '|' || ics[1].ControlRef != "2" {
		t.Fatalf("expected second interchange custom UNA delimiters, got %+v ref=%q", ics[1].Delimiters, ics[1].ControlRef)
	}

	// 3. AllMessages preserves stream order when UNG..UNE precedes ungrouped UNH..UNT, and caps slice when ungrouped.
	mixed := []byte("UNB+UNOC:3+A+B+261209:1200+1'UNG+ORDERS+A+B+261209:1200+G1+UN+D:96A'UNH+M1+ORDERS:D:96A:UN'UNT+2+M1'UNE+1+G1'UNH+M2+ORDERS:D:96A:UN'UNT+2+M2'UNZ+2+1'")
	icMixed, err := Parse(mixed)
	if err != nil {
		t.Fatal(err)
	}
	all := icMixed.AllMessages()
	if len(all) != 2 || all[0].MsgRef != "M1" || all[1].MsgRef != "M2" {
		t.Fatalf("expected AllMessages stream order [M1, M2], got %+v", all)
	}
	icUngrp, _ := Parse([]byte("UNB+UNOC:3+A+B+261209:1200+1'UNH+M1+ORDERS:D:96A:UN'UNT+2+M1'UNZ+1+1'"))
	ungrpMsgs := icUngrp.AllMessages()
	if cap(ungrpMsgs) != len(ungrpMsgs) {
		t.Fatalf("expected capped AllMessages slice len=%d cap=%d", len(ungrpMsgs), cap(ungrpMsgs))
	}
}

func TestNIT840CONTRLCodes(t *testing.T) {
	// Unsupported syntax -> 2; missing UNT/UNE/UNZ -> 4; charset -> 21; ref mismatch -> 28; count mismatch -> 29.
	raw := []byte("UNB+BADS:3+S+R+261209:1200+1'UNG+ORDERS+S+R+261209:1200+G1+UN+D:96A'UNH+1+ORDERS:D:96A:UN'UNT+9+WRONG'UNE+9+BADG'UNZ+9+BADIC'")
	ic, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, iss := range Validate(ic) {
		got[iss.Code] = iss.CONTRLCode
	}
	want := map[string]string{
		"ERR_UNSUPPORTED_SYNTAX": "2",
		"ERR_UNT_REF_MISMATCH":   "28",
		"ERR_UNT_COUNT_MISMATCH": "29",
		"ERR_UNE_REF_MISMATCH":   "28",
		"ERR_UNE_COUNT_MISMATCH": "29",
		"ERR_UNZ_REF_MISMATCH":   "28",
		"ERR_UNZ_COUNT_MISMATCH": "29",
	}
	for code, wantC := range want {
		if got[code] != wantC {
			t.Errorf("%s CONTRLCode=%q, want %q", code, got[code], wantC)
		}
	}

	unoaIC, _ := Parse([]byte("UNB+UNOA:3+S+R+261209:1200+1'UNH+1+ORDERS:D:96A:UN'FTX+AAI+++low'UNT+3+1'UNZ+1+1'"))
	for _, iss := range Validate(unoaIC) {
		if iss.Code == "ERR_CHARSET_VIOLATION" && iss.CONTRLCode != "21" {
			t.Fatalf("expected ERR_CHARSET_VIOLATION CONTRLCode 21, got %q", iss.CONTRLCode)
		}
		if iss.CONTRLCode == "44" {
			t.Fatalf("unexpected non-existent CONTRLCode 44: %+v", iss)
		}
	}
}

func TestNIT842CommaDecimalV4UNALessAndSummaryALC(t *testing.T) {
	// 1. UNOY:4 with UNA:+.?*' and comma decimals in VERMAS VGM passes cleanly.
	v4Comma := []byte("UNA:+.?*~UNB+UNOY:4+S+R+20261209:1200+1~UNH+1+VERMAS:D:16B:UN~BGM+749+V1+9~EQD+CN+CSQU3054383+45G1~MEA+AAE+VGM+KGM:24200,5~UNT+5+1~UNZ+1+1~")
	icV4, err := Parse(v4Comma)
	if err != nil {
		t.Fatal(err)
	}
	if iss := Validate(icV4); len(iss) != 0 {
		t.Fatalf("expected 0 issues for UNOY:4 comma decimal VERMAS, got %+v", iss)
	}

	// 2. UNA-less UNOC:3 with comma decimal VERMAS VGM passes cleanly.
	noUNAComma := []byte("UNB+UNOC:3+S+R+261209:1200+1'UNH+1+VERMAS:D:16B:UN'BGM+749+V1+9'EQD+CN+CSQU3054383+45G1'MEA+AAE+VGM+KGM:24200,5'UNT+5+1'UNZ+1+1'")
	icNoUNA, err := Parse(noUNAComma)
	if err != nil {
		t.Fatal(err)
	}
	if iss := Validate(icNoUNA); len(iss) != 0 {
		t.Fatalf("expected 0 issues for UNA-less comma decimal VERMAS, got %+v", iss)
	}

	// 3. Explicit UNA3='.' in v3 still rejects comma decimal in ParseDecimalInt64.
	strictDot, _ := Parse([]byte("UNA:+.? 'UNB+UNOC:3+S+R+261209:1200+1'UNH+1+VERMAS:D:16B:UN'BGM+749+V1+9'EQD+CN+CSQU3054383+45G1'MEA+AAE+VGM+KGM:24200,5'UNT+5+1'UNZ+1+1'"))
	if iss := Validate(strictDot); len(iss) == 0 || iss[0].Code != "ERR_VERMAS_MISSING_VGM" {
		t.Fatalf("expected strict UNA3='.' v3 to reject comma VGM, got %+v", iss)
	}

	// 4. INVOIC summary ALC after UNS+S reconciles cleanly without false WARN_INVOIC_MOA_IMBALANCE.
	invSummaryALC := []byte("UNA:+.? 'UNB+UNOC:3+S+R+261209:1200+1'UNH+1+INVOIC:D:96A:UN'BGM+380+I1+9'LIN+1++4006381333931:EN'QTY+47:1:PCE'MOA+203:100.00'UNS+S'MOA+79:100.00'ALC+C++++FREIGHT'MOA+8:25.00'MOA+125:125.00'MOA+176:0.00'MOA+77:125.00'UNT+13+1'UNZ+1+1'")
	icInv, err := Parse(invSummaryALC)
	if err != nil {
		t.Fatal(err)
	}
	if iss := Validate(icInv); len(iss) != 0 {
		t.Fatalf("expected 0 issues for INVOIC summary ALC, got %+v", iss)
	}
}

func TestNITCWKRegressions(t *testing.T) {
	// 1. Segments before UNB after UNA must fail Parse.
	if _, err := Parse([]byte("UNA:+.? 'UNH+1+ORDERS:D:96A:UN'BGM+220+1+9'UNT+3+1'UNB+UNOC:3+A+B+261209:1200+1'UNZ+1+1'")); err == nil {
		t.Fatalf("expected error for UNH before UNB")
	}

	// 2. UNA DecMark collision must fail Parse.
	if _, err := Parse([]byte("UNA:+.. 'UNB+UNOC:3+A+B+261209:1200+1'UNZ+0+1'")); err == nil {
		t.Fatalf("expected error for UNA DecMark collision")
	}

	// 3. Invalid UNB date/time in v4 must fail Validate.
	icBadDate, err := Parse([]byte("UNB+UNOC:4+S+R+20260229:2599+1'UNZ+0+1'"))
	if err != nil {
		t.Fatalf("Parse bad date failed: %v", err)
	}
	issues := Validate(icBadDate)
	var hasDate, hasTime, hasEmpty bool
	for _, iss := range issues {
		switch iss.Code {
		case "ERR_INVALID_UNB_DATE":
			hasDate = true
		case "ERR_INVALID_UNB_TIME":
			hasTime = true
		case "ERR_NO_MESSAGES":
			hasEmpty = true
		}
	}
	if !hasDate || !hasTime || !hasEmpty {
		t.Fatalf("expected date/time/empty errors, got %+v", issues)
	}

	// 4. FormatDecimalInt64 must never panic on scale >= 64.
	if got := FormatDecimalInt64(123, '.', 64); len(got) != 66 || got[:2] != "0." {
		t.Fatalf("unexpected FormatDecimalInt64(123, '.', 64) = %q", got)
	}
}

func TestNITDBKMidStreamUTF8BOM(t *testing.T) {
	bom := "\xEF\xBB\xBF"
	cases := []struct {
		name      string
		raw       string
		wantRefs  []string
		wantTypes []string
	}{
		{
			name:      "bom_before_second_UNA_after_UNZ",
			raw:       bom + "UNA:+.? 'UNB+UNOC:3+S1+R1+261209:1200+IC1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNZ+1+IC1'\n" + bom + "UNA^|.? ~UNB|UNOC^3|S2|R2|261209^1200|IC2~UNH|2|INVOIC^D^96A^UN~BGM|380|IV1|9~UNT|3|2~UNZ|1|IC2~",
			wantRefs:  []string{"IC1", "IC2"},
			wantTypes: []string{"ORDERS", "INVOIC"},
		},
		{
			name:      "bom_before_second_UNB_after_UNZ",
			raw:       "UNB+UNOC:3+S1+R1+261209:1200+IC1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'UNT+3+1'UNZ+1+IC1'\r\n" + bom + "UNB+UNOC:3+S2+R2+261209:1200+IC2'UNH+2+DESADV:D:96A:UN'BGM+351+DN1+9'UNT+3+2'UNZ+1+IC2'\n" + bom,
			wantRefs:  []string{"IC1", "IC2"},
			wantTypes: []string{"ORDERS", "DESADV"},
		},
		{
			name:      "bom_before_second_interchange_without_UNZ",
			raw:       "UNB+UNOC:3+S1+R1+261209:1200+IC1'UNH+1+ORDERS:D:96A:UN'UNT+2+1'\n" + bom + "UNA:+.? 'UNB+UNOC:3+S2+R2+261209:1200+IC2'UNH+2+ORDERS:D:96A:UN'UNT+2+2'UNZ+1+IC2'",
			wantRefs:  []string{"IC1", "IC2"},
			wantTypes: []string{"ORDERS", "ORDERS"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ics, err := ParseAll([]byte(tc.raw))
			if err != nil {
				t.Fatalf("ParseAll failed: %v", err)
			}
			if len(ics) != len(tc.wantRefs) {
				t.Fatalf("got %d interchanges, want %d", len(ics), len(tc.wantRefs))
			}
			for i, ic := range ics {
				if ic.ControlRef != tc.wantRefs[i] {
					t.Errorf("ic[%d].ControlRef = %q, want %q", i, ic.ControlRef, tc.wantRefs[i])
				}
				msgs := ic.AllMessages()
				if len(msgs) != 1 || msgs[0].MsgType != tc.wantTypes[i] {
					t.Errorf("ic[%d] msgs = %+v, want MsgType %q", i, msgs, tc.wantTypes[i])
				}
			}
		})
	}
}

func TestNITEDMUNOCCheckRunes(t *testing.T) {
	// Valid European UTF-8 chars (whose continuation bytes are in 0x80..0x9F) must pass UNOC/UNOD.
	for _, syn := range []string{"UNOC", "UNOD"} {
		raw := "UNB+" + syn + ":3+MÜLLER+FRANÇOIS+261209:1200+IC1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'FTX+AAI+++ÄÖÜ ÉÇÑ ß €100'UNT+4+1'UNZ+1+IC1'"
		ic, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s Parse failed: %v", syn, err)
		}
		for _, iss := range Validate(ic) {
			if iss.Code == "ERR_CHARSET_VIOLATION" {
				t.Errorf("%s falsely rejected valid UTF-8 European text: %+v", syn, iss)
			}
		}
	}

	// C0, DEL, C1 Unicode control characters, and invalid raw UTF-8 bytes must still fail.
	badCases := []struct {
		name string
		text string
	}{
		{"c0_bel", "A\x07B"},
		{"del", "A\x7fB"},
		{"c1_u0080", "A\u0080B"},
		{"c1_u009f", "A\u009fB"},
		{"invalid_utf8_latin1", "M\xc4LLER"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := "UNB+UNOC:3+S+R+261209:1200+IC1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1+9'FTX+AAI+++" + tc.text + "'UNT+4+1'UNZ+1+IC1'"
			ic, err := Parse([]byte(raw))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			var gotErr bool
			for _, iss := range Validate(ic) {
				if iss.Code == "ERR_CHARSET_VIOLATION" {
					gotErr = true
					break
				}
			}
			if !gotErr {
				t.Errorf("expected ERR_CHARSET_VIOLATION for %s, got %+v", tc.name, Validate(ic))
			}
		})
	}
}
