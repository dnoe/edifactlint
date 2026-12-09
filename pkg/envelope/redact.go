package envelope

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// RedactOptions controls which segments remain untouched during redaction.
type RedactOptions struct {
	KeepSegments map[string]bool
}

// Redact scrubs PII, partner IDs, and prices/rates while preserving delimiters, byte structure,
// segment counts, and valid GS1 Mod-10 / ISO 6346 check digits.
func Redact(raw []byte) ([]byte, error) {
	return RedactWithOptions(raw, RedactOptions{})
}

// RedactWithOptions scrubs sensitive EDIFACT fields except segments listed in opts.KeepSegments.
func RedactWithOptions(raw []byte, opts RedactOptions) ([]byte, error) {
	ics, err := ParseAll(raw)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Grow(len(raw))

	for ii, ic := range ics {
		if ii > 0 {
			out.WriteByte('\n')
		}
		if len(ic.UNARaw) == 9 {
			out.Write(ic.UNARaw)
			out.WriteByte('\n')
		}
		d := ic.Delimiters
		for _, seg := range ic.Segments {
			if opts.KeepSegments[seg.Tag] {
				out.Write(seg.Raw)
				out.WriteByte('\n')
				continue
			}
			redacted := redactSegment(seg, d)
			out.WriteString(redacted)
			out.WriteByte(d.SegTerm)
			out.WriteByte('\n')
		}
	}
	return out.Bytes(), nil
}

func redactSegment(seg Segment, d Delimiters) string {
	// Rebuild segment from elements using d.ElemSep & d.CompSep.
	parts := make([]string, len(seg.Elements)+1)
	parts[0] = seg.Tag
	for i, el := range seg.Elements {
		parts[i+1] = el.Raw
	}

	switch seg.Tag {
	case "UNB":
		// Preserve S001 (elem 1), redact S002 sender (elem 2) and S003 receiver (elem 3), and S005 password (elem 6)
		if len(seg.Elements) >= 2 {
			parts[2] = redactFirstComp(seg.Elements[1], d, "SENDER")
		}
		if len(seg.Elements) >= 3 {
			parts[3] = redactFirstComp(seg.Elements[2], d, "RECEIVER")
		}
		if len(seg.Elements) >= 6 && seg.Elements[5].Value() != "" {
			parts[6] = maskAlnumPreserveLen(seg.Elements[5].Value())
		}
	case "UNG":
		if len(seg.Elements) >= 2 {
			parts[2] = redactFirstComp(seg.Elements[1], d, "SENDER")
		}
		if len(seg.Elements) >= 3 {
			parts[3] = redactFirstComp(seg.Elements[2], d, "RECEIVER")
		}
	case "NAD":
		// Elem 2 = party ID (preserve valid GLN-13 Mod-10 if agency==9), Elem 3..9 = name/address/city/postcode
		if len(seg.Elements) >= 2 {
			id := seg.CompVal(2, 0)
			agency := seg.CompVal(2, 2)
			if agency == "9" && ValidateGLN(id) {
				redGLN := deterministicGS1Digits(id, 13)
				parts[2] = replaceFirstComp(seg.Elements[1], d, redGLN)
			} else if id != "" {
				parts[2] = replaceFirstComp(seg.Elements[1], d, maskAlnumPreserveLen(id))
			}
		}
		for idx := 3; idx <= len(seg.Elements); idx++ {
			if seg.Elements[idx-1].Raw != "" {
				parts[idx] = redactAllCompsPreserveLen(seg.Elements[idx-1], d)
			}
		}
	case "CTA":
		if len(seg.Elements) >= 2 {
			parts[2] = redactAllCompsPreserveLen(seg.Elements[1], d)
		}
	case "COM":
		if len(seg.Elements) >= 1 {
			parts[1] = redactFirstComp(seg.Elements[0], d, "redacted@example.invalid")
		}
	case "FTX":
		// Redact free text in elem 4 (C108)
		if len(seg.Elements) >= 4 && seg.Elements[3].Raw != "" {
			parts[4] = redactAllCompsPreserveLen(seg.Elements[3], d)
		}
	case "RFF":
		// Preserve qualifier, mask reference number unless special SM1/SM2
		if len(seg.Elements) >= 1 {
			qual := strings.ToUpper(seg.CompVal(1, 0))
			val := seg.CompVal(1, 1)
			if val != "" && qual != "SM1" && qual != "SM2" {
				parts[1] = Escape(qual, d) + string(d.CompSep) + maskAlnumPreserveLen(val)
			}
		}
	case "GIN":
		if strings.ToUpper(seg.ElemVal(1)) == "BJ" {
			for ei := 2; ei <= len(seg.Elements); ei++ {
				val := seg.CompVal(ei, 0)
				if val == "" {
					continue
				}
				if norm, ok := ValidateSSCC18(val); ok {
					redSSCC := deterministicGS1Digits(norm, 18)
					if len(val) == 20 && strings.HasPrefix(val, "00") {
						redSSCC = "00" + redSSCC
					}
					parts[ei] = redSSCC
				} else {
					parts[ei] = maskDigitsPreserveLen(val)
				}
			}
		}
	case "EQD":
		if strings.ToUpper(seg.ElemVal(1)) == "CN" && len(seg.Elements) >= 2 {
			cid := seg.CompVal(2, 0)
			if info, err := ValidateISO6346(cid); err == nil && info.Valid {
				parts[2] = replaceFirstComp(seg.Elements[1], d, deterministicISO6346(cid))
			} else if cid != "" {
				parts[2] = replaceFirstComp(seg.Elements[1], d, maskAlnumPreserveLen(cid))
			}
		}
	case "PRI", "MOA":
		// Elem 1 comp 1 holds price/amount
		if len(seg.Elements) >= 1 && len(seg.Elements[0].Components) >= 2 {
			amt := seg.Elements[0].Components[1]
			if amt != "" {
				comps := append([]string(nil), seg.Elements[0].Components...)
				comps[1] = redactNumericPreserveDec(amt, d.DecMark)
				parts[1] = joinEscapedComps(comps, d)
			}
		}
	case "ALC":
		// Redact free-text/monetary descriptions in elem 5 if any
		if len(seg.Elements) >= 5 && seg.Elements[4].Raw != "" {
			parts[5] = redactAllCompsPreserveLen(seg.Elements[4], d)
		}
	}

	return strings.Join(parts, string(d.ElemSep))
}

func joinEscapedComps(comps []string, d Delimiters) string {
	out := make([]string, len(comps))
	for i, c := range comps {
		out[i] = Escape(c, d)
	}
	return strings.Join(out, string(d.CompSep))
}

func redactFirstComp(el Element, d Delimiters, prefix string) string {
	if len(el.Components) == 0 {
		return maskAlnumPreserveLen(el.Unescaped)
	}
	comps := append([]string(nil), el.Components...)
	if comps[0] != "" {
		if len(comps[0]) <= len(prefix) {
			comps[0] = maskAlnumPreserveLen(comps[0])
		} else {
			comps[0] = prefix + maskAlnumPreserveLen(comps[0][len(prefix):])
		}
	}
	return joinEscapedComps(comps, d)
}

func replaceFirstComp(el Element, d Delimiters, newVal string) string {
	if len(el.Components) == 0 {
		return Escape(newVal, d)
	}
	comps := append([]string(nil), el.Components...)
	comps[0] = newVal
	return joinEscapedComps(comps, d)
}

func redactAllCompsPreserveLen(el Element, d Delimiters) string {
	if len(el.Components) == 0 {
		return maskAlnumPreserveLen(el.Unescaped)
	}
	comps := make([]string, len(el.Components))
	for i, c := range el.Components {
		comps[i] = maskAlnumPreserveLen(c)
	}
	return joinEscapedComps(comps, d)
}

func maskAlnumPreserveLen(s string) string {
	if s == "" {
		return ""
	}
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c >= '0' && c <= '9':
			b[i] = '9'
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
			b[i] = 'X'
		}
	}
	return string(b)
}

func maskDigitsPreserveLen(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		if b[i] >= '0' && b[i] <= '9' {
			b[i] = '9'
		}
	}
	return string(b)
}

func redactNumericPreserveDec(s string, decMark byte) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == decMark || c == '-' || c == '+' {
			continue
		}
		if c >= '0' && c <= '9' {
			b[i] = '1'
		} else {
			b[i] = '1'
		}
	}
	return string(b)
}

func deterministicGS1Digits(seed string, totalLen int) string {
	h := sha256.Sum256([]byte("edifactlint-gs1:" + seed))
	val := binary.BigEndian.Uint64(h[:8])
	bodyLen := totalLen - 1
	var buf [32]byte
	for i := bodyLen - 1; i >= 0; i-- {
		buf[i] = byte('0' + (val % 10))
		val /= 10
		if val == 0 {
			h = sha256.Sum256(h[:])
			val = binary.BigEndian.Uint64(h[:8])
		}
	}
	body := string(buf[:bodyLen])
	cd, err := ComputeGS1Mod10(body)
	if err != nil {
		return strings.Repeat("0", totalLen)
	}
	return body + string(cd)
}

func deterministicISO6346(seed string) string {
	h := sha256.Sum256([]byte("edifactlint-iso6346:" + seed))
	v := binary.BigEndian.Uint64(h[:8])
	// Preserve 4th char category ('U', 'J', 'Z') if valid, use 'RED' owner prefix
	cat := byte('U')
	if len(seed) >= 4 && (seed[3] == 'U' || seed[3] == 'J' || seed[3] == 'Z') {
		cat = seed[3]
	}
	serial := v % 1_000_000
	prefix10 := fmt.Sprintf("RED%c%06d", cat, serial)
	cd, err := ComputeISO6346CheckDigit(prefix10)
	if err != nil {
		return "REDU0000008"
	}
	return prefix10 + string(cd)
}
