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

	// 3. 18-digit SSCC-18 or 8/12/13/14-digit GTIN/GLN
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
	if (len(clean) == 8 || len(clean) == 12 || len(clean) == 13 || len(clean) == 14) && isAllASCIIDigits(clean) {
		cd, err := ComputeGS1Mod10(clean[:len(clean)-1])
		if err == nil {
			valid := clean[len(clean)-1] == cd
			status := "VALID"
			if !valid {
				status = fmt.Sprintf("INVALID (got %c, expected %c)", clean[len(clean)-1], cd)
			}
			label := fmt.Sprintf("GS1 GTIN-%d", len(clean))
			if len(clean) == 13 {
				label = "GS1 GTIN-13 / GLN-13"
			}
			return ExplainResult{
				Query:       q,
				Category:    "gs1_gtin_gln",
				Title:       fmt.Sprintf("%s %s — %s", label, clean, status),
				Description: fmt.Sprintf("%s Modulo-10 check digit %c (expected %c).", label, clean[len(clean)-1], cd),
				Details: map[string]string{
					"normalized":           clean,
					"digits":               fmt.Sprintf("%d", len(clean)),
					"check_digit":          string(clean[len(clean)-1]),
					"expected_check_digit": string(cd),
					"valid":                fmt.Sprintf("%t", valid),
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

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

var contrlActionCodes = map[string]string{
	"4": "This level and all lower levels rejected (interchange, functional group, or message contains syntax errors).",
	"7": "This level acknowledged (interchange, functional group, or message syntactically accepted; non-fatal warnings may still be reported).",
	"8": "Interchange received (preliminary UCI acknowledgement only per ISO 9735-4 DE 0083; not a partial/warning acceptance code for UCF/UCM).",
}

var contrlErrorCodes = map[string]string{
	"1":  "UNA service string advice not valid / not supported.",
	"2":  "Syntax version or level not supported.",
	"3":  "Message version/release not supported.",
	"4":  "Service segment missing (UNT, UNE, or UNZ).",
	"5":  "Trailer check in error.",
	"6":  "Data segment missing.",
	"7":  "Interchange recipient not actual recipient.",
	"12": "Invalid value (check digit, code list, or format violation).",
	"13": "Missing mandatory segment or data element.",
	"14": "Value not supported in this position.",
	"15": "Not supported in this position.",
	"16": "Too many constituents (elements or components exceed maximum).",
	"17": "No agreement.",
	"18": "Unspecified error.",
	"19": "Invalid decimal notation.",
	"20": "Character invalid as service character.",
	"21": "Invalid character(s) for active syntax repertoire (e.g. lowercase in UNOA or NUL/invalid UTF-8 in UNOY).",
	"22": "Invalid service character(s).",
	"23": "Unknown interchange sender.",
	"24": "Too old.",
	"25": "Test indicator not supported.",
	"26": "Duplicate detected.",
	"27": "Security function not supported.",
	"28": "References do not match (UNB/UNZ, UNG/UNE, or UNH/UNT).",
	"29": "Control count does not match number of instances received (UNT01, UNE01, or UNZ01).",
	"30": "Functional groups and messages mixed.",
	"31": "More than one message type in group.",
	"32": "Lower level empty.",
	"33": "Invalid occurrence outside message or group.",
	"34": "Nesting indicator not allowed.",
	"35": "Too many segment repetitions.",
	"36": "Too many segment group repetitions.",
	"37": "Invalid type of character(s).",
	"38": "Missing digit in front of decimal sign.",
	"39": "Data element too long.",
	"40": "Data element too short.",
	"41": "Permanent communication network error.",
	"42": "Temporary communication network error.",
	"43": "Unknown interchange recipient.",
}

var edifactCharsets = map[string]string{
	"UNOA": "Level A: Uppercase A-Z, digits 0-9, space, and restricted ISO 9735 Level A punctuation (. , - ( ) / = plus escaped service characters : + ' ?). Lowercase letters and Level B punctuation (! \" % & * ; < >) are syntax errors (CONTRL code 21).",
	"UNOB": "Level B: Uppercase A-Z, lowercase a-z, digits 0-9, space, Level A punctuation, and Level B punctuation (! \" % & * ; < >). Control characters, bytes >= 0x80, and symbols like # $ @ [ \\ ] ^ _ { | } ~ are syntax errors (CONTRL code 21).",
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
	"REMADV": "Remittance Advice (EANCOM D96A/D01B) — BGM 481, DOC+380/381 invoice/credit references, AJT adjustments, MOA+9/12/77.",
	"PRICAT": "Price/Sales Catalogue (EANCOM D96A/D01B) — BGM+9, PGI price group, LIN item, PRI+AAA/AAB, CUX, DTM.",
	"INVRPT": "Inventory Report (EANCOM D96A/D01B) — BGM+35, LIN item, QTY+145/156/198 stock levels, LOC+14/18, DTM.",
	"SLSRPT": "Sales Data Report (EANCOM D96A/D01B) — BGM+396, LOC+162 store/point-of-sale, LIN item, QTY+61/153, MOA+38.",
	"DELFOR": "Delivery Schedule (VDA/Odette/EANCOM D96A/D04A) — BGM+241, UNS+D, LIN, LOC+11/159, QTY+70 cumulative, SCC commitment horizons.",
	"DELJIT": "Delivery Just-In-Time / Call-Off (VDA/Odette/EANCOM D96A/D04A) — BGM+242, SEQ sequence groups, LOC+11/159, LIN, PAC/GIN kanban & serials.",
	"INSDES": "Instruction to Despatch (EANCOM/3PL D96A/D01B) — BGM+350, TDT+20, TOD incoterms, EQD+CN, LIN, QTY+113, PAC/GIN+BX, MEA+AAE+G.",
	"PRODAT": "Product Data / Master Catalogue (EANCOM D96A/D01B) — BGM+2, LIN, PIA SA/HS, IMD B/F, ALI origin, MEA dimensions, CCI/CAV attributes, DGS+IMD.",
	"CONTRL": "ISO 9735 Syntax & Service Report — UCI/UCF/UCM/UCS/UCD acknowledgment.",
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
	"UCI":     "Interchange Response (CONTRL): interchange control ref, S002/S003, action code (4/7/8), syntax error code (0085).",
	"UCF":     "Functional Group Response (CONTRL): group ref, S006/S007, action code (4/7), syntax error code (0085).",
	"UCM":     "Message Response (CONTRL): message ref, S009, action code (4/7), syntax error code (0085).",
	"UCS":     "Segment Error Indication (CONTRL): segment position in message + syntax error code (0085).",
	"UCD":     "Data Element Error Indication (CONTRL): syntax error code (0085) + element:component position.",
	"ERC":     "Application Error Information (APERAK): C901 application error code.",
	"FTX":     "Free Text: text subject qualifier (AAI/AAO) + C108 up to five 70-char text components.",
	"RFF":     "Reference: C506 qualifier (ON order, ACE ack, ACW message, VA VAT, FC fiscal, BN booking) + value.",
	"QTY":     "Quantity: C186 qualifier (12 despatch, 47 invoiced, 48 received, 61 return, 145/156 stock) + value + UOM.",
	"PRI":     "Price Details: C509 qualifier (AAA net, AAB gross) + unit price + price basis/UOM.",
	"DOC":     "Document/Message Details (REMADV): C002 document name code (380 invoice, 381 credit note) + document number.",
	"AJT":     "Adjustment Details (REMADV): adjustment reason code (4465) + line item number.",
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
	"SCC":     "Scheduling Conditions (DELFOR/DELJIT): delivery plan commitment status (1 firm, 4 forecast, 10 immediate) and frequency.",
	"GIS":     "General Indicator (DELFOR): processing indicator (e.g. GIS+37 complete delivery schedule).",
	"SEQ":     "Sequence Details (DELJIT): JIS/JIT sequence status indicator and sequence reference number.",
	"CCI":     "Characteristic/Class ID (PRODAT): product attribute class code and characteristic type code.",
	"CAV":     "Characteristic Value (PRODAT): coded or free-text attribute value paired with CCI.",
	"ALI":     "Additional Information (PRODAT): country of origin and special handling/tariff indicators.",
	"UNS":     "Section Control: separates header, detail (UNS+D), and summary (UNS+S) sections.",
}
