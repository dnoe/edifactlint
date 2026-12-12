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
	prevEnd := 0

	for _, ic := range ics {
		if len(ic.UNARaw) == 9 {
			searchLimit := len(raw)
			if len(ic.Segments) > 0 && ic.Segments[0].StartOffset <= searchLimit {
				searchLimit = ic.Segments[0].StartOffset
			}
			if rel := bytes.Index(raw[prevEnd:searchLimit], ic.UNARaw); rel >= 0 {
				u := prevEnd + rel
				out.Write(raw[prevEnd:u])
				out.Write(ic.UNARaw)
				prevEnd = u + len(ic.UNARaw)
			} else {
				out.Write(ic.UNARaw)
			}
		}
		d := ic.Delimiters
		for _, seg := range ic.Segments {
			if seg.StartOffset >= prevEnd && seg.EndOffset <= len(raw) {
				out.Write(raw[prevEnd:seg.StartOffset])
				prevEnd = seg.EndOffset
			}
			if opts.KeepSegments[seg.Tag] {
				out.Write(seg.Raw)
				continue
			}
			redacted := redactSegment(seg, d)
			out.WriteString(redacted)
			out.WriteByte(d.SegTerm)
		}
	}
	if prevEnd < len(raw) {
		out.Write(raw[prevEnd:])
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
		// Preserve S001 (elem 1), redact S002 sender (elem 2), S003 receiver (elem 3), and S005 password (elem 6)
		if len(seg.Elements) >= 2 {
			parts[2] = redactPartyComp(seg.Elements[1], d, "SENDER")
		}
		if len(seg.Elements) >= 3 {
			parts[3] = redactPartyComp(seg.Elements[2], d, "RECEIVER")
		}
		if len(seg.Elements) >= 6 && seg.Elements[5].Raw != "" {
			parts[6] = redactAllCompsFirstMask(seg.Elements[5], d)
		}
	case "UNG":
		if len(seg.Elements) >= 2 {
			parts[2] = redactPartyComp(seg.Elements[1], d, "SENDER")
		}
		if len(seg.Elements) >= 3 {
			parts[3] = redactPartyComp(seg.Elements[2], d, "RECEIVER")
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
			parts[1] = redactAllCompsFirstMask(seg.Elements[0], d)
		}
	case "FTX":
		// Redact free text in elem 4 (C108)
		if len(seg.Elements) >= 4 && seg.Elements[3].Raw != "" {
			parts[4] = redactAllCompsPreserveLen(seg.Elements[3], d)
		}
	case "RFF":
		// Preserve qualifier and trailing C506 components (3..5), mask reference number unless SM1/SM2
		if len(seg.Elements) >= 1 {
			parts[1] = mapElementReps(seg.Elements[0], d, func(comps []string) []string {
				if len(comps) < 2 {
					return comps
				}
				qual := strings.ToUpper(comps[0])
				if comps[1] != "" && qual != "SM1" && qual != "SM2" {
					out := append([]string(nil), comps...)
					out[1] = maskAlnumPreserveLen(comps[1])
					return out
				}
				return comps
			})
		}
	case "GIN":
		if strings.ToUpper(seg.ElemVal(1)) == "BJ" {
			for ei := 2; ei <= len(seg.Elements); ei++ {
				parts[ei] = mapElementReps(seg.Elements[ei-1], d, func(comps []string) []string {
					out := append([]string(nil), comps...)
					for ci, val := range comps {
						if val == "" {
							continue
						}
						if norm, ok := ValidateSSCC18(val); ok {
							redSSCC := deterministicGS1Digits(norm, 18)
							if len(val) == 20 && strings.HasPrefix(val, "00") {
								redSSCC = "00" + redSSCC
							}
							out[ci] = redSSCC
						} else {
							out[ci] = maskDigitsPreserveLen(val)
						}
					}
					return out
				})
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
	case "PRI", "MOA", "PCD", "RTE":
		// Elem 1 comp 1 (0-based index 1) holds price, amount, percentage, or unit rate
		if len(seg.Elements) >= 1 {
			parts[1] = mapElementReps(seg.Elements[0], d, func(comps []string) []string {
				if len(comps) < 2 || comps[1] == "" {
					return comps
				}
				out := append([]string(nil), comps...)
				out[1] = redactNumericPreserveDec(comps[1], d.DecMark)
				return out
			})
		}
	case "CUX":
		// Elem 3 holds exchange rate (5402)
		if len(seg.Elements) >= 3 && seg.Elements[2].Raw != "" {
			parts[3] = mapElementReps(seg.Elements[2], d, func(comps []string) []string {
				if len(comps) == 0 || comps[0] == "" {
					return comps
				}
				out := append([]string(nil), comps...)
				out[0] = redactNumericPreserveDec(comps[0], d.DecMark)
				return out
			})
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

func mapElementReps(el Element, d Delimiters, fn func(comps []string) []string) string {
	if len(el.Repetitions) > 0 {
		sep := d.RepSep
		if sep == 0 || sep == ' ' {
			sep = '*'
		}
		repOut := make([]string, len(el.Repetitions))
		for i, rep := range el.Repetitions {
			repOut[i] = joinEscapedComps(fn(rep), d)
		}
		return strings.Join(repOut, string(sep))
	}
	if len(el.Components) > 0 {
		return joinEscapedComps(fn(el.Components), d)
	}
	out := fn([]string{el.Unescaped})
	if len(out) == 0 {
		return ""
	}
	return Escape(out[0], d)
}

func redactAllCompsFirstMask(el Element, d Delimiters) string {
	return mapElementReps(el, d, func(comps []string) []string {
		if len(comps) == 0 || comps[0] == "" {
			return comps
		}
		out := append([]string(nil), comps...)
		out[0] = maskAlnumPreserveLen(comps[0])
		return out
	})
}

func redactFirstComp(el Element, d Delimiters, prefix string) string {
	return mapElementReps(el, d, func(comps []string) []string {
		if len(comps) == 0 || comps[0] == "" {
			return comps
		}
		out := append([]string(nil), comps...)
		if len(out[0]) <= len(prefix) {
			out[0] = maskAlnumPreserveLen(out[0])
		} else {
			out[0] = prefix + maskAlnumPreserveLen(out[0][len(prefix):])
		}
		return out
	})
}

func redactPartyComp(el Element, d Delimiters, prefix string) string {
	return mapElementReps(el, d, func(comps []string) []string {
		if len(comps) == 0 {
			return comps
		}
		out := append([]string(nil), comps...)
		if out[0] != "" {
			if len(out[0]) <= len(prefix) {
				out[0] = maskAlnumPreserveLen(out[0])
			} else {
				out[0] = prefix + maskAlnumPreserveLen(out[0][len(prefix):])
			}
		}
		for i := 2; i < len(out); i++ {
			if out[i] != "" {
				out[i] = maskAlnumPreserveLen(out[i])
			}
		}
		return out
	})
}

func replaceFirstComp(el Element, d Delimiters, newVal string) string {
	return mapElementReps(el, d, func(comps []string) []string {
		if len(comps) == 0 {
			return []string{newVal}
		}
		out := append([]string(nil), comps...)
		out[0] = newVal
		return out
	})
}

func redactAllCompsPreserveLen(el Element, d Delimiters) string {
	return mapElementReps(el, d, func(comps []string) []string {
		out := make([]string, len(comps))
		for i, c := range comps {
			out[i] = maskAlnumPreserveLen(c)
		}
		return out
	})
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
	s := strings.ToUpper(strings.TrimSpace(seed))
	h := sha256.Sum256([]byte("edifactlint-iso6346:" + seed))
	v := binary.BigEndian.Uint64(h[:8])
	// Preserve 4th char category ('U', 'J', 'Z', 'R') if valid, use 'RED' owner prefix
	cat := byte('U')
	if len(s) >= 4 && (s[3] == 'U' || s[3] == 'J' || s[3] == 'Z' || s[3] == 'R') {
		cat = s[3]
	}
	serial := v % 1_000_000
	prefix10 := fmt.Sprintf("RED%c%06d", cat, serial)
	cd, err := ComputeISO6346CheckDigit(prefix10)
	if err != nil {
		return "REDU0000008"
	}
	return prefix10 + string(cd)
}
