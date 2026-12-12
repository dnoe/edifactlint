package envelope

import (
	"fmt"
	"strings"
)

// ExplainResult is returned by Explain for offline EDIFACT dictionary & check-digit lookups.
type ExplainResult struct {
	Query       string            `json:"query"`
	Category    string            `json:"category"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Details     map[string]string `json:"details,omitempty"`
}

// Explain performs offline lookup for CONTRL codes, ISO 6346 containers, GS1 identifiers,
// EDIFACT charsets, ISO container size/types, segments, and v1 message types.
func Explain(query string) (ExplainResult, bool) {
	q := strings.TrimSpace(query)
	if q == "" {
		return ExplainResult{}, false
	}
	upper := strings.ToUpper(q)

	// 1. CONTRL:<code> or CONTRL-<code >
	if strings.HasPrefix(upper, "CONTRL:") || strings.HasPrefix(upper, "CONTRL-") {
		code := strings.TrimSpace(upper[7:])
		if desc, ok := contrlErrorCodes[code]; ok {
			return ExplainResult{
				Query:       q,
				Category:    "contrl_error_code",
				Title:       "ISO 9735 CONTRL Syntax Error Code " + code,
				Description: desc,
				Details:     map[string]string{"code": code, "segment": "UCI/UCM/UCS/UCD"},
			}, true
		}
		if desc, ok := contrlActionCodes[code]; ok {
			return ExplainResult{
				Query:       q,
				Category:    "contrl_action_code",
				Title:       "ISO 9735 CONTRL Action Code " + code,
				Description: desc,
				Details:     map[string]string{"action_code": code, "segment": "UCI/UCM"},
			}, true
		}
	}

	// 2. 11-char ISO 6346 container number check
	clean := strings.ReplaceAll(strings.ReplaceAll(upper, " ", ""), "-", "")
	if len(clean) == 11 {
		if info, err := ValidateISO6346(clean); err == nil {
			status := "VALID"
			if !info.Valid {
				status = fmt.Sprintf("INVALID (got %c, expected %c)", info.CheckDigit, info.ExpectedCheckDigit)
			}
			return ExplainResult{
				Query:       q,
				Category:    "iso6346_container",
				Title:       fmt.Sprintf("ISO 6346 Container %s — %s", info.Raw, status),
				Description: fmt.Sprintf("Owner: %s, Equipment Category: %c, Serial: %s, Check Digit: %c (Expected: %c)", info.OwnerCode, info.Category, info.Serial, info.CheckDigit, info.ExpectedCheckDigit),
				Details: map[string]string{
					"owner_code":           info.OwnerCode,
					"category":             string(info.Category),
					"serial":               info.Serial,
					"check_digit":          string(info.CheckDigit),
					"expected_check_digit": string(info.ExpectedCheckDigit),
					"valid":                fmt.Sprintf("%t", info.Valid),
				},
			}, true
		}
	}

	// 3. 18-digit SSCC-18 or 13/14-digit GTIN/GLN
	if norm, ok := ValidateSSCC18(clean); len(clean) == 18 || (len(clean) == 20 && strings.HasPrefix(clean, "00")) {
		cd, err := ComputeGS1Mod10(norm[:17])
		if err == nil {
			status := "VALID"
			if !ok {
				status = fmt.Sprintf("INVALID (got %c, expected %c)", norm[17], cd)
			}
			return ExplainResult{
				Query:       q,
				Category:    "gs1_sscc18",
				Title:       fmt.Sprintf("GS1 SSCC-18 %s — %s", norm, status),
				Description: fmt.Sprintf("Serial Shipping Container Code Modulo-10 check digit %c (expected %c).", norm[17], cd),
				Details: map[string]string{
					"normalized_sscc18":    norm,
					"expected_check_digit": string(cd),
					"valid":                fmt.Sprintf("%t", ok),
				},
			}, true
		}
	}

	// 4. Charsets
	if desc, ok := edifactCharsets[upper]; ok {
		return ExplainResult{
			Query:       q,
			Category:    "syntax_charset",
			Title:       "UN/EDIFACT Syntax Charset " + upper,
			Description: desc,
			Details:     map[string]string{"syntax_id": upper},
		}, true
	}

	// 5. ISO 6346 size/type code
	if desc, ok := ISO6346SizeTypeDesc(upper); ok {
		return ExplainResult{
			Query:       q,
			Category:    "iso6346_size_type",
			Title:       "ISO 6346 Size/Type " + upper,
			Description: desc,
		}, true
	}

	// 6. Message types
	if desc, ok := edifactMessageTypes[upper]; ok {
		return ExplainResult{
			Query:       q,
			Category:    "message_type",
			Title:       "UN/EDIFACT Message " + upper,
			Description: desc,
		}, true
	}

	// 7. Segments / composite qualifiers
	if desc, ok := edifactSegments[upper]; ok {
		return ExplainResult{
			Query:       q,
			Category:    "segment",
			Title:       "UN/EDIFACT Segment " + upper,
			Description: desc,
		}, true
	}

	return ExplainResult{}, false
}

var contrlActionCodes = map[string]string{
	"4": "This level and all lower levels rejected (interchange, functional group, or message contains syntax errors).",
	"7": "This level acknowledged (interchange, functional group, or message syntactically accepted; non-fatal warnings may still be reported).",
	"8": "Interchange received (preliminary UCI acknowledgement only per ISO 9735-4 DE 0083; not a partial/warning acceptance code for UCF/UCM).",
}

var contrlErrorCodes = map[string]string{
	"1":  "UNA service string advice not valid.",
	"2":  "Syntax version or level not supported.",
	"3":  "Message version/release not supported.",
	"4":  "Service segment missing.",
	"5":  "Interchange recipient not valid.",
	"6":  "Interchange sender not valid.",
	"7":  "Duplicate interchange / message reference.",
	"12": "Invalid value (check digit, code list, reference mismatch, or format violation).",
	"13": "Missing mandatory segment or data element.",
	"14": "Value not supported in this position.",
	"15": "Not supported in this position.",
	"16": "Too many constituents (elements or components exceed maximum).",
	"17": "Unspecified error.",
	"18": "Unspecified reference error.",
	"19": "Invalid decimal notation.",
	"20": "Character invalid as service character.",
	"21": "Invalid character(s).",
	"22": "Invalid service character(s).",
	"23": "Unknown interchange sender.",
	"24": "Too old.",
	"25": "Test indicator not supported.",
	"26": "Duplicate detected.",
	"27": "Security function not supported.",
	"28": "Syntax version or level (UNB S001) not supported.",
	"29": "References do not match (UNB/UNZ, UNG/UNE, or UNH/UNT).",
	"30": "Too many repetitions.",
	"31": "Too many segments.",
	"32": "Trailing delimiter / too many data elements.",
	"33": "Too few data elements.",
	"35": "Too many sub-elements / components.",
	"36": "Too few sub-elements / components.",
	"37": "Invalid character(s) for active syntax level (e.g. lowercase in UNOA).",
	"39": "Segment or message control count mismatch (UNT01, UNE01, or UNZ01).",
	"40": "Data element too long.",
	"41": "Data element too short.",
	"42": "Permanent error.",
	"43": "Transient error.",
	"44": "Missing trailer segment (UNT, UNE, or UNZ).",
}

var edifactCharsets = map[string]string{
	"UNOA": "Level A: Uppercase A-Z, digits 0-9, space, and restricted ISO 9735 Level A punctuation (. , - ( ) / = plus escaped service characters : + ' ?). Lowercase letters and Level B punctuation (! \" % & * ; < >) are syntax errors (CONTRL code 37).",
	"UNOB": "Level B: Uppercase A-Z, lowercase a-z, digits 0-9, space, Level A punctuation, and Level B punctuation (! \" % & * ; < >). Control characters, bytes >= 0x80, and symbols like # $ @ [ \\ ] ^ _ { | } ~ are syntax errors (CONTRL code 37).",
	"UNOC": "Level C: ISO/IEC 8859-1 Latin-1 character set (accented European characters supported).",
	"UNOD": "Level D: ISO/IEC 8859-2 Latin-2 character set (Central/Eastern European characters).",
	"UNOE": "Level E: ISO/IEC 8859-5 Cyrillic character set.",
	"UNOF": "Level F: ISO/IEC 8859-7 Greek character set.",
	"UNOG": "Level G: ISO/IEC 8859-8 Hebrew character set.",
	"UNOH": "Level H: ISO/IEC 8859-9 Latin-5 Turkish character set.",
	"UNOI": "Level I: ISO/IEC 8859-15 Latin-9 European character set.",
	"UNOJ": "Level J: ISO/IEC 8859-6 Arabic character set.",
	"UNOK": "Level K: ISO/IEC 10646 / ISO/IEC 8859-4 Baltic character set.",
	"UNOW": "Level W: UTF-8 Unicode (ISO/IEC 10646) introduced in ISO 9735 Version 4.",
	"UNOX": "Level X: ISO/IEC 2022 code extension techniques.",
	"UNOY": "Level Y: UTF-8 Unicode (ISO/IEC 10646) — default for modern SMDG & DCSA interchanges.",
	"UNOZ": "Level Z: Multi-octet ISO/IEC 10646 / non-ISO character repertoire.",
}

var edifactMessageTypes = map[string]string{
	"ORDERS": "Purchase Order (EANCOM D96A/D01B) — buyer order header, NAD parties, LIN items, QTY, PRI, MOA/CNT+2.",
	"ORDRSP": "Purchase Order Response (EANCOM D96A/D01B) — BGM 29/4/27 response, RFF+ON, LIN action codes 1/3/5/7.",
	"DESADV": "Despatch Advice / ASN (EANCOM D96A/D01B) — CPS packing tree, GIN+BJ SSCC-18 pallets/cartons, LIN/QTY+12.",
	"INVOIC": "Commercial Invoice & Credit Note (EANCOM D96A/D01B) — BGM 380/381/384, TAX VAT, ALC charges, MOA+79/125/176/77.",
	"RECADV": "Receiving Advice (EANCOM D96A/D01B) — BGM 632, QTY+48 received vs QTY+194/195 variance, QVR discrepancy codes.",
	"CODECO": "Container Gate-In / Gate-Out Report (SMDG) — BGM 34/36, EQD+CN ISO 6346 container, DTM+7, LOC+165, VGM/seals.",
	"COARRI": "Container Discharge / Loading Report (SMDG) — BGM 44/46/270, TDT+20 vessel/voyage, EQD+CN, LOC+147 stowage.",
	"COPARN": "Container Announcement / Pre-Advice & Release (SMDG) — BGM 11/12/126, RFF+BN booking, EQD+CN, TMP/DGS.",
	"BAPLIE": "Vessel Stowage Bayplan (SMDG 2.2 D95B / 3.1 D13B) — LOC+147 BBBRRTT coordinates, EQD+CN, MEA+WT, TMP+2, DGS+IMD.",
	"VERMAS": "SOLAS Verified Gross Mass (SMDG D16B) — BGM+749, NAD+SPC signatory, EQD+CN, RFF+SM1/SM2, MEA+AAE+VGM.",
	"IFTMIN": "Forwarding & Bill of Lading Instruction (D00B/D13B) — TDT+20, LOC+9/11/88/7, NAD CZ/CN/N1/FW, GID/SGP.",
	"IFTSTA": "Multimodal Shipment Status (D00B/D13B) — CNI consignment, STS status 21/24/48/71, DTM, LOC, EQD+CN.",
	"CONTRL": "ISO 9735 Syntax & Service Report — UCI/UCM/UCS/UCD acknowledgment.",
	"APERAK": "Application Error & Acknowledgment — BGM AP/CA/RE, RFF, ERC application error codes, FTX diagnostic text.",
}

var edifactSegments = map[string]string{
	"UNA":     "Service String Advice (9 bytes): UNA<comp><elem><dec><rel><rep><term>, e.g. UNA:+.? '.",
	"UNB":     "Interchange Header: S001 (syntax ID:ver), S002 (sender), S003 (receiver), S004 (date:time), 0020 (control ref).",
	"UNG":     "Functional Group Header: optional grouping envelope matching UNE trailer.",
	"UNH":     "Message Header: 0062 (message ref) + S009 (type:version:release:agency:assoc).",
	"UNT":     "Message Trailer: UNT01 inclusive segment count from UNH through UNT; UNT02 must match UNH01.",
	"UNE":     "Functional Group Trailer: UNE01 message count in group; UNE02 must match UNG05.",
	"UNZ":     "Interchange Trailer: UNZ01 top-level message (or group) count; UNZ02 must match UNB05.",
	"BGM":     "Beginning of Message: document type code (e.g. 220 ORDERS, 351 DESADV, 380 INVOIC, 749 VERMAS), doc number, function code.",
	"DTM":     "Date/Time/Period: qualifier (137 doc date, 2 delivery, 7 event, 798 VGM date) + value + format code (102 CCYYMMDD, 203 CCYYMMDDHHMM).",
	"NAD":     "Name & Address: party qualifier (BY, SU, DP, IV, CZ, CN, CA, SPC) + party ID (agency 9 = GS1 GLN-13).",
	"LIN":     "Line Item: line number + action code + item ID (EN/SRV = GS1 GTIN).",
	"CPS":     "Consignment Packing Sequence (DESADV): hierarchical ID + parent ID + packaging level (1 inner, 3 outer, 4 flat).",
	"GIN":     "Goods Identity Number: GIN+BJ carries GS1 SSCC-18 pallet/carton serial shipping container codes.",
	"MOA":     "Monetary Amount: MOA+203 line net, MOA+79 total lines, MOA+125 taxable, MOA+176 tax, MOA+77 invoice total, MOA+9 amount due.",
	"ALC":     "Allowance or Charge: A (allowance) or C (charge) with percentage/rate and MOA+8.",
	"TAX":     "Duty/Tax/Fee Details: TAX+7 VAT category, rate (elem 5 comp 3), and MOA+124 tax amount.",
	"EQD":     "Equipment Details: EQD+CN carries ISO 6346 container number and size/type code (22G1, 45G1, 45R1).",
	"LOC":     "Place/Location Identification: POL (9), POD (11), POR (83/88), gate/depot (165), vessel stowage cell (147).",
	"LOC+147": "Vessel Stowage Location (BAPLIE/COARRI): ISO 9711 Bay-Row-Tier coordinate (6 digits in SMDG 2.2, 7 digits in 3.1).",
	"MEA":     "Measurements: MEA+AAE+VGM (SOLAS verified gross mass), MEA+WT (gross weight).",
	"TMP":     "Temperature: TMP+2 transport temperature in Celsius/Fahrenheit (e.g. -18.0 CEL).",
	"DGS":     "Dangerous Goods: DGS+IMD IMDG class + UN number.",
}
