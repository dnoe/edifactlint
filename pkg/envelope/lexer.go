package envelope

import (
	"bytes"
	"fmt"
	"strings"
)

func skipWSAndBOM(raw []byte, pos int) int {
	for pos < len(raw) {
		if raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\r' || raw[pos] == '\n' {
			pos++
			continue
		}
		if len(raw)-pos >= 3 && raw[pos] == 0xEF && raw[pos+1] == 0xBB && raw[pos+2] == 0xBF {
			pos += 3
			continue
		}
		break
	}
	return pos
}

// ExtractDelimiters inspects byte 0 (after optional UTF-8 BOM and leading whitespace)
// and extracts ISO 9735 delimiters from UNA or defaults for UNB.
// Returns the delimiters, the byte offset where segments begin (after UNA[0:9] and any trailing CR/LF), and any error.
func ExtractDelimiters(raw []byte) (Delimiters, int, error) {
	if len(raw) == 0 {
		return Delimiters{}, 0, ErrInvalidInterchange
	}
	pos := skipWSAndBOM(raw, 0)
	if len(raw)-pos < 3 {
		return Delimiters{}, 0, ErrInvalidInterchange
	}

	if bytes.Equal(raw[pos:pos+3], []byte("UNA")) {
		if len(raw)-pos < 9 {
			return Delimiters{}, 0, fmt.Errorf("%w: truncated UNA service string", ErrInvalidInterchange)
		}
		d := Delimiters{
			CompSep: raw[pos+3],
			ElemSep: raw[pos+4],
			DecMark: raw[pos+5],
			RelChar: raw[pos+6],
			RepSep:  raw[pos+7],
			SegTerm: raw[pos+8],
			HasUNA:  true,
		}
		if d.DecMark == ' ' {
			d.DecMark = '.'
		}
		if err := validateDelimiterSet(d); err != nil {
			return Delimiters{}, 0, err
		}
		next := pos + 9
		for next < len(raw) && (raw[next] == '\r' || raw[next] == '\n') {
			next++
		}
		unbPos := next
		for unbPos < len(raw) && (raw[unbPos] == ' ' || raw[unbPos] == '\t' || raw[unbPos] == '\r' || raw[unbPos] == '\n') {
			unbPos++
		}
		if len(raw)-unbPos >= 4 && isTagCI(raw[unbPos:unbPos+3], "UNB") && raw[unbPos+3] == d.ElemSep {
			d.SyntaxID, d.SyntaxVer = peekUNBSyntax(raw[unbPos+4:], d.CompSep, d.ElemSep, d.SegTerm)
			if (d.SyntaxVer == "1" || d.SyntaxVer == "2" || d.SyntaxVer == "3") && d.RepSep != ' ' {
				// ISO 9735 Syntax v1-v3 reserve UNA5 as a space; do not split data on UNA5.
				d.RepSep = ' '
			}
		}
		return d, next, nil
	}

	if isTagCI(raw[pos:pos+3], "UNB") {
		d := DefaultDelimiters()
		// Peek S001 syntax version if available (e.g. UNB+UNOC:4+...) to set v4 repSep='*'.
		if len(raw)-pos >= 4 && raw[pos+3] == d.ElemSep {
			d.SyntaxID, d.SyntaxVer = peekUNBSyntax(raw[pos+4:], d.CompSep, d.ElemSep, d.SegTerm)
			if d.SyntaxVer == "4" {
				d.RepSep = '*'
			}
		}
		return d, pos, nil
	}

	return Delimiters{}, 0, ErrInvalidInterchange
}

func peekUNBSyntax(afterFirstElem []byte, compSep, elemSep, segTerm byte) (string, string) {
	end := 0
	for end < len(afterFirstElem) && end < 32 && afterFirstElem[end] != elemSep && afterFirstElem[end] != segTerm {
		end++
	}
	s001 := afterFirstElem[:end]
	colon := bytes.IndexByte(s001, compSep)
	if colon < 0 || colon+1 >= len(s001) {
		return "", ""
	}
	syntaxID := string(s001[:colon])
	verPart := s001[colon+1:]
	if nextColon := bytes.IndexByte(verPart, compSep); nextColon >= 0 {
		verPart = verPart[:nextColon]
	}
	return syntaxID, string(verPart)
}

func isTagCI(b []byte, tag string) bool {
	if len(b) < 3 || len(tag) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		c := b[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c != tag[i] {
			return false
		}
	}
	return true
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isInvalidServiceDelimiter(b byte) bool {
	return b < 0x20 || b == 0x7F || b == ' ' || isASCIIAlnum(b)
}

func validateDelimiterSet(d Delimiters) error {
	if isInvalidServiceDelimiter(d.CompSep) || isInvalidServiceDelimiter(d.ElemSep) || isInvalidServiceDelimiter(d.SegTerm) {
		return fmt.Errorf("%w: UNA delimiter cannot be control, whitespace, or alphanumeric", ErrInvalidInterchange)
	}
	if d.CompSep == d.ElemSep || d.ElemSep == d.SegTerm || d.CompSep == d.SegTerm {
		return fmt.Errorf("%w: UNA delimiter collision", ErrInvalidInterchange)
	}
	if d.HasRelChar() {
		if isInvalidServiceDelimiter(d.RelChar) {
			return fmt.Errorf("%w: UNA release char cannot be control, whitespace, or alphanumeric", ErrInvalidInterchange)
		}
		if d.RelChar == d.SegTerm || d.RelChar == d.ElemSep || d.RelChar == d.CompSep {
			return fmt.Errorf("%w: UNA release char collides with delimiter", ErrInvalidInterchange)
		}
		if d.HasRepSep() && d.RelChar == d.RepSep {
			return fmt.Errorf("%w: UNA release char collides with repetition separator", ErrInvalidInterchange)
		}
	}
	if d.HasRepSep() {
		if isInvalidServiceDelimiter(d.RepSep) {
			return fmt.Errorf("%w: UNA repetition separator cannot be control, whitespace, or alphanumeric", ErrInvalidInterchange)
		}
		if d.RepSep == d.SegTerm || d.RepSep == d.ElemSep || d.RepSep == d.CompSep {
			return fmt.Errorf("%w: UNA repetition separator collides with delimiter", ErrInvalidInterchange)
		}
	}
	if d.DecMark != '.' && d.DecMark != ',' {
		return fmt.Errorf("%w: invalid UNA decimal mark %q", ErrInvalidInterchange, d.DecMark)
	}
	if d.DecMark == d.CompSep || d.DecMark == d.ElemSep || d.DecMark == d.SegTerm ||
		(d.HasRelChar() && d.DecMark == d.RelChar) ||
		(d.HasRepSep() && d.DecMark == d.RepSep) {
		return fmt.Errorf("%w: UNA decimal mark %q collides with delimiter", ErrInvalidInterchange, d.DecMark)
	}
	return nil
}

// Parse parses the first EDIFACT interchange in raw using DefaultLimits.
func Parse(raw []byte) (*Interchange, error) {
	ics, err := ParseWithLimits(raw, DefaultLimits())
	if err != nil {
		return nil, err
	}
	if len(ics) == 0 {
		return nil, ErrInvalidInterchange
	}
	return ics[0], nil
}

// ParseAll parses one or more concatenated EDIFACT interchanges in raw using DefaultLimits.
func ParseAll(raw []byte) ([]*Interchange, error) {
	return ParseWithLimits(raw, DefaultLimits())
}

// ParseWithLimits parses one or more EDIFACT interchanges subject to strict memory/size limits.
func ParseWithLimits(raw []byte, lim Limits) ([]*Interchange, error) {
	if lim.MaxBytes > 0 && len(raw) > lim.MaxBytes {
		return nil, fmt.Errorf("%w: payload size %d exceeds %d bytes", ErrLimitsExceeded, len(raw), lim.MaxBytes)
	}
	if len(raw) == 0 {
		return nil, ErrInvalidInterchange
	}

	var out []*Interchange
	cursor := 0
	totalSegs := 0
	totalElems := 0

	for cursor < len(raw) {
		// Skip leading whitespace and UTF-8 BOM sequences at stream start or between interchanges.
		cursor = skipWSAndBOM(raw, cursor)
		if cursor >= len(raw) {
			break
		}

		d, segStart, err := ExtractDelimiters(raw[cursor:])
		if err != nil {
			return nil, err
		}
		unaStart := cursor
		cursor += segStart

		// Fast pre-scan of segment count for this interchange to bound allocations and avoid slice doubling.
		segCountEst := 0
		if lim.MaxSegments > 0 {
			scanPos := cursor
			for scanPos < len(raw) {
				for scanPos < len(raw) && (raw[scanPos] == '\r' || raw[scanPos] == '\n' || raw[scanPos] == ' ' || raw[scanPos] == '\t') {
					scanPos++
				}
				if scanPos >= len(raw) {
					break
				}
				if segCountEst > 0 && len(raw)-scanPos >= 3 && raw[scanPos] == 0xEF && raw[scanPos+1] == 0xBB && raw[scanPos+2] == 0xBF {
					if _, _, uerr := ExtractDelimiters(raw[scanPos:]); uerr == nil {
						break
					}
				}
				if segCountEst > 0 && len(raw)-scanPos >= 9 && bytes.Equal(raw[scanPos:scanPos+3], []byte("UNA")) {
					if _, _, uerr := ExtractDelimiters(raw[scanPos:]); uerr == nil {
						break
					}
				}
				end, ok := scanSegmentEnd(raw, scanPos, d)
				if !ok {
					return nil, fmt.Errorf("%w: unterminated segment at offset %d", ErrInvalidInterchange, scanPos)
				}
				segCountEst++
				if totalSegs+segCountEst > lim.MaxSegments {
					return nil, fmt.Errorf("%w: segment count exceeds %d", ErrLimitsExceeded, lim.MaxSegments)
				}
				if segCountEst > 1 && end-scanPos >= 4 && (raw[scanPos] == 'U' || raw[scanPos] == 'u') && (raw[scanPos+1] == 'N' || raw[scanPos+1] == 'n') && (raw[scanPos+2] == 'B' || raw[scanPos+2] == 'b') && raw[scanPos+3] == d.ElemSep {
					segCountEst--
					break
				}
				if end-scanPos >= 3 && (raw[scanPos] == 'U' || raw[scanPos] == 'u') && (raw[scanPos+1] == 'N' || raw[scanPos+1] == 'n') && (raw[scanPos+2] == 'Z' || raw[scanPos+2] == 'z') && (end-scanPos == 3 || raw[scanPos+3] == d.ElemSep) {
					break
				}
				scanPos = end + 1
			}
		}

		ic := &Interchange{
			Delimiters: d,
			Segments:   make([]Segment, 0, segCountEst),
		}
		if d.HasUNA {
			// Find exact 9-byte UNA slice
			uPos := skipWSAndBOM(raw, unaStart)
			if uPos+9 <= len(raw) {
				ic.UNARaw = raw[uPos : uPos+9]
			}
		}

		// Scan segments until UNZ (inclusive) or EOF.
		segIndex := 0
		var activeGroup *FunctionalGroup
		var activeMsg *Message
		activeMsgStart := -1
		activeMsgSegCount := 0
		type msgSegSpan struct {
			groupIdx int
			msgIdx   int
			start    int
			end      int
		}
		var msgSpans []msgSegSpan
		flushActiveMsg := func(endSegIdx, endOffset int) {
			if activeMsg == nil {
				return
			}
			if activeMsg.EndOffset == 0 && endOffset >= activeMsg.StartOffset {
				activeMsg.EndOffset = endOffset
				activeMsg.ByteLen = endOffset - activeMsg.StartOffset
			}
			var gIdx, mIdx int
			if activeGroup != nil {
				gIdx = len(ic.Groups)
				mIdx = len(activeGroup.Messages)
				activeGroup.Messages = append(activeGroup.Messages, *activeMsg)
			} else {
				gIdx = -1
				mIdx = len(ic.Messages)
				ic.Messages = append(ic.Messages, *activeMsg)
			}
			msgSpans = append(msgSpans, msgSegSpan{
				groupIdx: gIdx,
				msgIdx:   mIdx,
				start:    activeMsgStart,
				end:      endSegIdx,
			})
			activeMsg = nil
			activeMsgStart = -1
			activeMsgSegCount = 0
		}
		var scratch parseScratch

		for cursor < len(raw) {
			for cursor < len(raw) && (raw[cursor] == '\r' || raw[cursor] == '\n' || raw[cursor] == ' ' || raw[cursor] == '\t') {
				cursor++
			}
			if cursor >= len(raw) {
				break
			}
			if ic.UNB.Tag == "UNB" && len(raw)-cursor >= 3 && raw[cursor] == 0xEF && raw[cursor+1] == 0xBB && raw[cursor+2] == 0xBF {
				if _, _, uerr := ExtractDelimiters(raw[cursor:]); uerr == nil {
					break
				}
			}
			if ic.UNB.Tag == "UNB" && len(raw)-cursor >= 9 && bytes.Equal(raw[cursor:cursor+3], []byte("UNA")) {
				if _, _, uerr := ExtractDelimiters(raw[cursor:]); uerr == nil {
					break
				}
			}

			segStart := cursor
			segEnd, ok := scanSegmentEnd(raw, cursor, d)
			if !ok {
				return nil, fmt.Errorf("%w: unterminated segment at offset %d", ErrInvalidInterchange, cursor)
			}
			segRaw := raw[cursor:segEnd] // without segTerm
			fullEnd := segEnd + 1        // including segTerm
			segWithTerm := raw[cursor:fullEnd]

			segIndex++
			totalSegs++
			if lim.MaxSegments > 0 && totalSegs > lim.MaxSegments {
				return nil, fmt.Errorf("%w: segment count exceeds %d", ErrLimitsExceeded, lim.MaxSegments)
			}

			var seg Segment
			var elemCount int
			seg, elemCount, err = parseSegmentBytes(segRaw, segWithTerm, d, segIndex, cursor, fullEnd, lim, &scratch)
			if err != nil {
				return nil, err
			}
			if seg.Tag == "UNB" && ic.UNB.Tag == "UNB" {
				// Duplicate/new UNB before UNZ: finalize current unclosed interchange and re-parse this UNB as a new interchange.
				totalSegs--
				cursor = segStart
				break
			}
			totalElems += elemCount
			if lim.MaxTotalElems > 0 && totalElems > lim.MaxTotalElems {
				return nil, fmt.Errorf("%w: total element count exceeds %d", ErrLimitsExceeded, lim.MaxTotalElems)
			}

			if ic.UNB.Tag == "" && seg.Tag != "UNB" {
				return nil, fmt.Errorf("%w: first segment after UNA must be UNB, got %q", ErrInvalidInterchange, seg.Tag)
			}
			ic.Segments = append(ic.Segments, seg)

			switch seg.Tag {
			case "UNB":
				ic.UNB = seg
				ic.SyntaxID = seg.CompVal(1, 0)
				ic.SyntaxVer = seg.CompVal(1, 1)
				ic.Delimiters.SyntaxID = ic.SyntaxID
				ic.Delimiters.SyntaxVer = ic.SyntaxVer
				if !d.HasUNA && !d.HasRepSep() && ic.SyntaxVer == "4" {
					ic.Delimiters.RepSep = '*'
					d.RepSep = '*'
				} else if ic.SyntaxVer != "" && ic.SyntaxVer != "4" && d.RepSep != ' ' {
					ic.Delimiters.RepSep = ' '
					d.RepSep = ' '
				}
				ic.SenderID = seg.CompVal(2, 0)
				ic.SenderQual = seg.CompVal(2, 1)
				ic.SenderRouting = seg.CompVal(2, 2)
				ic.ReceiverID = seg.CompVal(3, 0)
				ic.ReceiverQual = seg.CompVal(3, 1)
				ic.ReceiverRouting = seg.CompVal(3, 2)
				ic.ControlRef = seg.ElemVal(5)
			case "UNG":
				flushActiveMsg(len(ic.Segments)-1, segStart)
				if activeGroup != nil {
					ic.Groups = append(ic.Groups, *activeGroup)
				}
				activeGroup = &FunctionalGroup{
					UNG:      seg,
					MsgType:  seg.ElemVal(1),
					GroupRef: seg.ElemVal(5),
				}
			case "UNH":
				flushActiveMsg(len(ic.Segments)-1, segStart)
				seg.MsgPos = 1
				// Replace appended envelope copy's MsgPos
				ic.Segments[len(ic.Segments)-1].MsgPos = 1
				activeMsgStart = len(ic.Segments) - 1
				activeMsgSegCount = 1
				msg := Message{
					UNH:         seg,
					MsgRef:      seg.ElemVal(1),
					MsgType:     strings.ToUpper(strings.TrimSpace(seg.CompVal(2, 0))),
					Version:     seg.CompVal(2, 1),
					Release:     seg.CompVal(2, 2),
					Agency:      seg.CompVal(2, 3),
					AssocCode:   seg.CompVal(2, 4),
					StartOffset: cursor,
				}
				if activeGroup != nil {
					msg.GroupRef = activeGroup.GroupRef
				}
				activeMsg = &msg
			case "UNT":
				if activeMsg != nil {
					activeMsgSegCount++
					seg.MsgPos = activeMsgSegCount
					ic.Segments[len(ic.Segments)-1].MsgPos = seg.MsgPos
					segCopy := seg
					activeMsg.UNT = &segCopy
					activeMsg.EndOffset = fullEnd
					activeMsg.ByteLen = fullEnd - activeMsg.StartOffset
					flushActiveMsg(len(ic.Segments), fullEnd)
				}
			case "UNE":
				flushActiveMsg(len(ic.Segments)-1, segStart)
				if activeGroup != nil {
					segCopy := seg
					activeGroup.UNE = &segCopy
					ic.Groups = append(ic.Groups, *activeGroup)
					activeGroup = nil
				}
			case "UNZ":
				flushActiveMsg(len(ic.Segments)-1, segStart)
				if activeGroup != nil {
					ic.Groups = append(ic.Groups, *activeGroup)
					activeGroup = nil
				}
				segCopy := seg
				ic.UNZ = &segCopy
			default:
				if activeMsg != nil {
					activeMsgSegCount++
					seg.MsgPos = activeMsgSegCount
					ic.Segments[len(ic.Segments)-1].MsgPos = seg.MsgPos
				}
			}

			cursor = fullEnd
			for cursor < len(raw) && (raw[cursor] == '\r' || raw[cursor] == '\n') {
				cursor++
			}
			if seg.Tag == "UNZ" {
				break
			}
		}

		if activeMsg != nil {
			endOff := cursor
			if len(ic.Segments) > 0 {
				endOff = ic.Segments[len(ic.Segments)-1].EndOffset
			}
			flushActiveMsg(len(ic.Segments), endOff)
		}
		if activeGroup != nil {
			ic.Groups = append(ic.Groups, *activeGroup)
		}
		for _, sp := range msgSpans {
			segs := ic.Segments[sp.start:sp.end:sp.end]
			if sp.groupIdx >= 0 {
				ic.Groups[sp.groupIdx].Messages[sp.msgIdx].Segments = segs
			} else {
				ic.Messages[sp.msgIdx].Segments = segs
			}
		}

		if ic.UNB.Tag != "UNB" {
			return nil, fmt.Errorf("%w: missing UNB interchange header", ErrInvalidInterchange)
		}
		ic.Raw = raw[unaStart:cursor]
		out = append(out, ic)
	}

	return out, nil
}

// scanSegmentEnd finds the first unescaped d.SegTerm starting at offset start.
// An odd number of immediately preceding d.RelChar bytes escapes d.SegTerm;
// an even number (including 0, or 2 in "??'") leaves d.SegTerm active.
func scanSegmentEnd(raw []byte, start int, d Delimiters) (int, bool) {
	if !d.HasRelChar() {
		if idx := bytes.IndexByte(raw[start:], d.SegTerm); idx >= 0 {
			return start + idx, true
		}
		return 0, false
	}
	relRun := 0
	for i := start; i < len(raw); i++ {
		b := raw[i]
		if b == d.RelChar {
			relRun++
			continue
		}
		if b == d.SegTerm && (relRun%2 == 0) {
			return i, true
		}
		relRun = 0
	}
	return 0, false
}

func isValidSegmentTag(t string) bool {
	if len(t) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		c := t[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}

type parseScratch struct {
	elems    [][]byte
	comps    [][]byte
	reps     [][]byte
	elemSlab []Element
	compSlab []string
	intern   map[string]string
}

func (sc *parseScratch) allocElements(n int) []Element {
	if n == 0 {
		return nil
	}
	const chunk = 1024
	if cap(sc.elemSlab)-len(sc.elemSlab) < n {
		sz := chunk
		if n > sz {
			sz = n
		}
		sc.elemSlab = make([]Element, 0, sz)
	}
	start := len(sc.elemSlab)
	end := start + n
	sc.elemSlab = sc.elemSlab[:end]
	return sc.elemSlab[start:end:end]
}

func (sc *parseScratch) allocStrings(n int) []string {
	if n == 0 {
		return nil
	}
	const chunk = 1024
	if cap(sc.compSlab)-len(sc.compSlab) < n {
		sz := chunk
		if n > sz {
			sz = n
		}
		sc.compSlab = make([]string, 0, sz)
	}
	start := len(sc.compSlab)
	end := start + n
	sc.compSlab = sc.compSlab[:end]
	return sc.compSlab[start:end:end]
}

func (sc *parseScratch) internBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) <= 24 {
		if sc.intern != nil {
			if s, ok := sc.intern[string(b)]; ok {
				return s
			}
		}
		s := string(b)
		if sc.intern == nil {
			sc.intern = make(map[string]string, 64)
		}
		if len(sc.intern) < 4096 {
			sc.intern[s] = s
		}
		return s
	}
	return string(b)
}

func parseSegmentBytes(segBody, segWithTerm []byte, d Delimiters, segIdx, startOff, endOff int, lim Limits, sc *parseScratch) (Segment, int, error) {
	sc.elems = splitEscapedInto(segBody, d.ElemSep, d.RelChar, sc.elems[:0])
	rawElems := sc.elems
	if len(rawElems) == 0 {
		return Segment{}, 0, fmt.Errorf("%w: empty segment", ErrInvalidInterchange)
	}
	if lim.MaxElemsPerSeg > 0 && len(rawElems) > lim.MaxElemsPerSeg {
		return Segment{}, 0, fmt.Errorf("%w: segment %d exceeds %d elements", ErrLimitsExceeded, segIdx, lim.MaxElemsPerSeg)
	}

	rawTag := sc.internBytes(rawElems[0])
	if !isValidSegmentTag(rawTag) {
		return Segment{}, 0, fmt.Errorf("%w: invalid segment tag %q", ErrInvalidInterchange, rawTag)
	}
	tag := strings.ToUpper(rawTag)

	elems := sc.allocElements(len(rawElems) - 1)
	useRep := d.HasRepSep()
	hasRel := d.HasRelChar()

	for i := 1; i < len(rawElems); i++ {
		eb := rawElems[i]
		if lim.MaxElemBytes > 0 && len(eb) > lim.MaxElemBytes {
			return Segment{}, 0, fmt.Errorf("%w: element exceeds %d bytes", ErrLimitsExceeded, lim.MaxElemBytes)
		}
		ebHasRel := hasRel && bytes.IndexByte(eb, d.RelChar) >= 0
		var rawStr, unesc string
		if ebHasRel {
			rawStr = string(eb)
			unesc = UnescapeBytes(eb, d.RelChar)
		} else {
			rawStr = sc.internBytes(eb)
			unesc = rawStr
		}
		el := Element{
			Raw:       rawStr,
			Unescaped: unesc,
		}
		if useRep && bytes.IndexByte(eb, d.RepSep) >= 0 {
			sc.reps = splitEscapedInto(eb, d.RepSep, d.RelChar, sc.reps[:0])
			reps := make([][]string, len(sc.reps))
			for ri, rb := range sc.reps {
				if bytes.IndexByte(rb, d.CompSep) >= 0 {
					sc.comps = splitEscapedInto(rb, d.CompSep, d.RelChar, sc.comps[:0])
					comps := sc.allocStrings(len(sc.comps))
					for ci, cb := range sc.comps {
						if hasRel && bytes.IndexByte(cb, d.RelChar) >= 0 {
							comps[ci] = UnescapeBytes(cb, d.RelChar)
						} else {
							comps[ci] = sc.internBytes(cb)
						}
					}
					reps[ri] = comps
				} else {
					rep := sc.allocStrings(1)
					if hasRel && bytes.IndexByte(rb, d.RelChar) >= 0 {
						rep[0] = UnescapeBytes(rb, d.RelChar)
					} else {
						rep[0] = sc.internBytes(rb)
					}
					reps[ri] = rep
				}
			}
			el.Repetitions = reps
			if len(reps) > 0 {
				el.Components = reps[0]
			}
		} else if bytes.IndexByte(eb, d.CompSep) >= 0 {
			sc.comps = splitEscapedInto(eb, d.CompSep, d.RelChar, sc.comps[:0])
			comps := sc.allocStrings(len(sc.comps))
			for ci, cb := range sc.comps {
				if ebHasRel {
					comps[ci] = UnescapeBytes(cb, d.RelChar)
				} else {
					comps[ci] = sc.internBytes(cb)
				}
			}
			el.Components = comps
		}
		elems[i-1] = el
	}

	return Segment{
		Tag:         tag,
		RawTag:      rawTag,
		Elements:    elems,
		Raw:         segWithTerm,
		Index:       segIdx,
		StartOffset: startOff,
		EndOffset:   endOff,
	}, len(elems), nil
}

// splitEscapedInto splits b on sep into dst except when preceded by an odd number of active relChar bytes.
func splitEscapedInto(b []byte, sep, relChar byte, dst [][]byte) [][]byte {
	if relChar == 0 || relChar == ' ' {
		start := 0
		for {
			idx := bytes.IndexByte(b[start:], sep)
			if idx < 0 {
				dst = append(dst, b[start:])
				return dst
			}
			dst = append(dst, b[start:start+idx])
			start += idx + 1
		}
	}
	start := 0
	relRun := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == relChar {
			relRun++
			continue
		}
		if c == sep && (relRun%2 == 0) {
			dst = append(dst, b[start:i])
			start = i + 1
		}
		relRun = 0
	}
	dst = append(dst, b[start:])
	return dst
}

// splitEscaped splits b on sep except when preceded by an odd number of active relChar bytes.
func splitEscaped(b []byte, sep, relChar byte) [][]byte {
	return splitEscapedInto(b, sep, relChar, nil)
}

// UnescapeBytes removes single release-character escapes (odd relChar prefixes) while preserving pairs (?? -> ?).
func UnescapeBytes(b []byte, relChar byte) string {
	if relChar == 0 || relChar == ' ' || bytes.IndexByte(b, relChar) < 0 {
		return string(b)
	}
	var out strings.Builder
	out.Grow(len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == relChar && i+1 < len(b) {
			i++
			out.WriteByte(b[i])
			continue
		}
		out.WriteByte(b[i])
	}
	return out.String()
}

// Escape escapes EDIFACT service characters in s using d.RelChar.
func Escape(s string, d Delimiters) string {
	if d.RelChar == ' ' {
		return s
	}
	if d.RelChar == 0 {
		d.RelChar = '?'
	}
	needs := false
	useRep := d.HasRepSep()
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == d.RelChar || c == d.SegTerm || c == d.ElemSep || c == d.CompSep || (useRep && c == d.RepSep) {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == d.RelChar || c == d.SegTerm || c == d.ElemSep || c == d.CompSep || (useRep && c == d.RepSep) {
			b.WriteByte(d.RelChar)
		}
		b.WriteByte(c)
	}
	return b.String()
}
