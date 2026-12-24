package envelope

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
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
		effDec := ic.EffectiveDecMark()
		for _, seg := range ic.Segments {
			if seg.StartOffset >= prevEnd && seg.EndOffset <= len(raw) {
				out.Write(raw[prevEnd:seg.StartOffset])
				prevEnd = seg.EndOffset
			}
			if opts.KeepSegments[seg.Tag] {
				out.Write(seg.Raw)
				continue
			}
			redacted := redactSegment(seg, d, effDec)
			out.WriteString(redacted)
			out.WriteByte(d.SegTerm)
		}
	}
	if prevEnd < len(raw) {
		out.Write(raw[prevEnd:])
	}
	return out.Bytes(), nil
}

func isActiveDelim(b byte, d Delimiters) bool {
	if b == d.CompSep || b == d.ElemSep || b == d.SegTerm {
		return true
	}
	if d.HasRelChar() && b == d.RelChar {
		return true
	}
	if d.HasRepSep() && b == d.RepSep {
		return true
	}
	return false
}

func pickSafeByte(d Delimiters, candidates ...byte) byte {
	for _, c := range candidates {
		if !isActiveDelim(c, d) && c != d.DecMark {
			return c
		}
	}
	for _, c := range candidates {
		if !isActiveDelim(c, d) {
			return c
		}
	}
	return 'X'
}

func letterMask(d Delimiters) byte {
	return pickSafeByte(d, 'X', 'Y', 'Z', 'Q', 'K', 'M', 'N', 'A')
}

func digitMask(d Delimiters) byte {
	return pickSafeByte(d, '9', '8', '7', '6', '5', '4', '3', '2', '1', '0')
}

func zeroMask(d Delimiters) byte {
	return pickSafeByte(d, '0', '1', '2', '3', '4', '5', '6', '7', '8', '9')
}

func safeLiteralPrefix(prefix string, d Delimiters) string {
	lm := letterMask(d)
	var b strings.Builder
	b.Grow(len(prefix))
	for i := 0; i < len(prefix); i++ {
		if isActiveDelim(prefix[i], d) || prefix[i] == d.DecMark {
			b.WriteByte(lm)
		} else {
			b.WriteByte(prefix[i])
		}
	}
	return b.String()
}

func escapeSafe(s string, d Delimiters) string {
	if d.HasRelChar() {
		return Escape(s, d)
	}
	var b strings.Builder
	b.Grow(len(s))
	lm := letterMask(d)
	for i := 0; i < len(s); i++ {
		if isActiveDelim(s[i], d) {
			b.WriteByte(lm)
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func redactSegment(seg Segment, d Delimiters, effDec byte) string {
	parts := make([]string, len(seg.Elements)+1)
	parts[0] = seg.Tag
	for i, el := range seg.Elements {
		parts[i+1] = el.Raw
	}

	switch seg.Tag {
	case "UNB":
		// Preserve S001 (elem 1), redact S002 sender (elem 2), S003 receiver (elem 3),
		// S005 password (elem 6), and 0032 communications agreement ID (elem 10).
		if len(seg.Elements) >= 2 {
			parts[2] = redactPartyComp(seg.Elements[1], d, safeLiteralPrefix("SENDER", d))
		}
		if len(seg.Elements) >= 3 {
			parts[3] = redactPartyComp(seg.Elements[2], d, safeLiteralPrefix("RECEIVER", d))
		}
		if len(seg.Elements) >= 6 && seg.Elements[5].Raw != "" {
			parts[6] = redactAllCompsFirstMask(seg.Elements[5], d)
		}
		if len(seg.Elements) >= 10 && seg.Elements[9].Raw != "" {
			parts[10] = redactAllCompsPreserveLen(seg.Elements[9], d)
		}
	case "UNG", "UCI", "UCF":
		if len(seg.Elements) >= 2 {
			parts[2] = redactPartyComp(seg.Elements[1], d, safeLiteralPrefix("SENDER", d))
		}
		if len(seg.Elements) >= 3 {
			parts[3] = redactPartyComp(seg.Elements[2], d, safeLiteralPrefix("RECEIVER", d))
		}
	case "BGM", "DOC":
		// Elem 2 holds document/invoice number (C106.1004 or DE 1004).
		if len(seg.Elements) >= 2 && seg.Elements[1].Raw != "" {
			parts[2] = redactAllCompsFirstMask(seg.Elements[1], d)
		}
	case "NAD":
		// Elem 2 = party ID (preserve valid GLN-13 Mod-10 if agency==9), Elem 3..9 = name/address/city/postcode.
		if len(seg.Elements) >= 2 {
			parts[2] = mapElementReps(seg.Elements[1], d, func(comps []string) []string {
				if len(comps) == 0 {
					return comps
				}
				out := append([]string(nil), comps...)
				id := strings.TrimSpace(out[0])
				agency := ""
				if len(out) > 2 {
					agency = strings.TrimSpace(out[2])
				}
				if id == "" {
					return out
				}
				if agency == "9" && ValidateGLN(id) {
					out[0] = deterministicGS1Digits(id, 13)
				} else {
					out[0] = maskAlnumPreserveLen(out[0], d)
				}
				return out
			})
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
		for ei := 1; ei <= len(seg.Elements); ei++ {
			if seg.Elements[ei-1].Raw != "" {
				parts[ei] = redactAllCompsFirstMask(seg.Elements[ei-1], d)
			}
		}
	case "FII", "PCI", "SEL", "EQA", "PNA", "ADR", "PAS", "ATT", "NAT", "CLI", "CAV", "TXT":
		for ei := 2; ei <= len(seg.Elements); ei++ {
			if seg.Elements[ei-1].Raw != "" {
				parts[ei] = redactAllCompsPreserveLen(seg.Elements[ei-1], d)
			}
		}
	case "FTX":
		if len(seg.Elements) >= 4 && seg.Elements[3].Raw != "" {
			parts[4] = redactAllCompsPreserveLen(seg.Elements[3], d)
		}
	case "RFF":
		if len(seg.Elements) >= 1 {
			parts[1] = mapElementReps(seg.Elements[0], d, func(comps []string) []string {
				if len(comps) < 2 {
					return comps
				}
				qual := strings.ToUpper(comps[0])
				if comps[1] != "" && qual != "SM1" && qual != "SM2" {
					out := append([]string(nil), comps...)
					out[1] = maskAlnumPreserveLen(comps[1], d)
					return out
				}
				return comps
			})
		}
	case "GIN":
		isBJ := strings.ToUpper(strings.TrimSpace(seg.ElemVal(1))) == "BJ"
		for ei := 2; ei <= len(seg.Elements); ei++ {
			parts[ei] = mapElementReps(seg.Elements[ei-1], d, func(comps []string) []string {
				out := append([]string(nil), comps...)
				for ci, val := range comps {
					if val == "" {
						continue
					}
					trimmed := strings.TrimSpace(val)
					if isBJ {
						if norm, ok := ValidateSSCC18(trimmed); ok {
							redSSCC := deterministicGS1Digits(norm, 18)
							if len(trimmed) == 20 && strings.HasPrefix(trimmed, "00") {
								redSSCC = "00" + redSSCC
							}
							out[ci] = redSSCC
						} else {
							out[ci] = maskDigitsPreserveLen(val, d)
						}
					} else {
						out[ci] = maskAlnumPreserveLen(val, d)
					}
				}
				return out
			})
		}
	case "EQD":
		isCN := strings.ToUpper(strings.TrimSpace(seg.ElemVal(1))) == "CN"
		if len(seg.Elements) >= 2 {
			parts[2] = mapElementReps(seg.Elements[1], d, func(comps []string) []string {
				if len(comps) == 0 || comps[0] == "" {
					return comps
				}
				out := append([]string(nil), comps...)
				cid := strings.TrimSpace(out[0])
				if isCN {
					if info, err := ValidateISO6346(cid); err == nil && info.Valid {
						out[0] = deterministicISO6346(cid, d)
						return out
					}
				}
				out[0] = maskAlnumPreserveLen(out[0], d)
				return out
			})
		}
	case "PRI", "MOA", "PCD", "RTE":
		if len(seg.Elements) >= 1 {
			parts[1] = mapElementReps(seg.Elements[0], d, func(comps []string) []string {
				if len(comps) < 2 || comps[1] == "" {
					return comps
				}
				out := append([]string(nil), comps...)
				out[1] = redactNumericPreserveDec(comps[1], effDec, d)
				return out
			})
		}
	case "CUX":
		if len(seg.Elements) >= 3 && seg.Elements[2].Raw != "" {
			parts[3] = mapElementReps(seg.Elements[2], d, func(comps []string) []string {
				if len(comps) == 0 || comps[0] == "" {
					return comps
				}
				out := append([]string(nil), comps...)
				out[0] = redactNumericPreserveDec(comps[0], effDec, d)
				return out
			})
		}
	case "ALC":
		if len(seg.Elements) >= 5 && seg.Elements[4].Raw != "" {
			parts[5] = redactAllCompsPreserveLen(seg.Elements[4], d)
		}
	}

	return strings.Join(parts, string(d.ElemSep))
}

func joinEscapedComps(comps []string, d Delimiters) string {
	out := make([]string, len(comps))
	for i, c := range comps {
		out[i] = escapeSafe(c, d)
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
	return escapeSafe(out[0], d)
}

func redactAllCompsFirstMask(el Element, d Delimiters) string {
	return mapElementReps(el, d, func(comps []string) []string {
		if len(comps) == 0 || comps[0] == "" {
			return comps
		}
		out := append([]string(nil), comps...)
		out[0] = maskAlnumPreserveLen(comps[0], d)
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
				out[0] = maskAlnumPreserveLen(out[0], d)
			} else {
				out[0] = prefix + maskAlnumPreserveLen(out[0][len(prefix):], d)
			}
		}
		for i := 2; i < len(out); i++ {
			if out[i] != "" {
				out[i] = maskAlnumPreserveLen(out[i], d)
			}
		}
		return out
	})
}

func redactAllCompsPreserveLen(el Element, d Delimiters) string {
	return mapElementReps(el, d, func(comps []string) []string {
		out := make([]string, len(comps))
		for i, c := range comps {
			out[i] = maskAlnumPreserveLen(c, d)
		}
		return out
	})
}

func maskAlnumPreserveLen(s string, d Delimiters) string {
	if s == "" {
		return ""
	}
	lm := letterMask(d)
	dm := digitMask(d)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsNumber(r):
			b.WriteByte(dm)
		case unicode.IsLetter(r):
			b.WriteByte(lm)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func maskDigitsPreserveLen(s string, d Delimiters) string {
	dm := digitMask(d)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsNumber(r) {
			b.WriteByte(dm)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func redactNumericPreserveDec(s string, effDec byte, d Delimiters) string {
	zm := zeroMask(d)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '-' || r == '+' {
			b.WriteRune(r)
			continue
		}
		if effDec == 0 && (r == '.' || r == ',') {
			b.WriteRune(r)
			continue
		}
		if effDec != 0 && byte(r) == effDec && r < 128 {
			b.WriteRune(r)
			continue
		}
		b.WriteByte(zm)
	}
	return b.String()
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

func deterministicISO6346(seed string, d Delimiters) string {
	s := strings.ToUpper(strings.TrimSpace(seed))
	h := sha256.Sum256([]byte("edifactlint-iso6346:" + seed))
	v := binary.BigEndian.Uint64(h[:8])
	cat := byte('U')
	if len(s) >= 4 && (s[3] == 'U' || s[3] == 'J' || s[3] == 'Z' || s[3] == 'R') {
		cat = s[3]
	}
	serial := v % 1_000_000
	prefix10 := fmt.Sprintf("RED%c%06d", cat, serial)
	cd, err := ComputeISO6346CheckDigit(prefix10)
	if err != nil {
		return maskAlnumPreserveLen("REDU0000008", d)
	}
	candidate := prefix10 + string(cd)
	for i := 0; i < len(candidate); i++ {
		if isActiveDelim(candidate[i], d) {
			return maskAlnumPreserveLen(candidate, d)
		}
	}
	return candidate
}
