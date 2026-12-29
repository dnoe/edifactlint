package envelope

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

var validSyntaxIDs = map[string]bool{
	"UNOA": true,
	"UNOB": true,
	"UNOC": true,
	"UNOD": true,
	"UNOE": true,
	"UNOF": true,
	"UNOG": true,
	"UNOH": true,
	"UNOI": true,
	"UNOJ": true,
	"UNOK": true,
	"UNOW": true,
	"UNOX": true,
	"UNOY": true,
	"UNOZ": true,
}

func isUNOAChar(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case ' ', '.', ',', '-', '(', ')', '/', '=', '+', ':', '\'', '?':
		return true
	}
	return false
}

func isUNOBChar(b byte) bool {
	if isUNOAChar(b) || (b >= 'a' && b <= 'z') {
		return true
	}
	switch b {
	case '!', '"', '%', '&', '*', ';', '<', '>':
		return true
	}
	return false
}

func iterElementLeafValues(el Element, fn func(string) bool) {
	if len(el.Repetitions) > 0 {
		for _, rep := range el.Repetitions {
			for _, comp := range rep {
				if !fn(comp) {
					return
				}
			}
		}
		return
	}
	if len(el.Components) > 0 {
		for _, comp := range el.Components {
			if !fn(comp) {
				return
			}
		}
		return
	}
	fn(el.Unescaped)
}

// Validate runs full ISO 9735 envelope, charset, check-digit, CPS DAG, and BAPLIE stowage checks.
func Validate(ic *Interchange) []Issue {
	if ic == nil {
		return []Issue{{Severity: "error", Code: "ERR_INVALID_INTERCHANGE", Message: "nil interchange", CONTRLCode: "13"}}
	}
	var issues []Issue

	// 1. Syntax identifier and version check
	synID := strings.ToUpper(strings.TrimSpace(ic.SyntaxID))
	if synID == "" {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_MISSING_SYNTAX_ID",
			Message:    "UNB S001 syntax identifier is missing",
			SegmentTag: "UNB",
			SegmentPos: ic.UNB.Index,
			ElementPos: 1,
			CONTRLCode: "13",
		})
	} else if !validSyntaxIDs[synID] {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_UNSUPPORTED_SYNTAX",
			Message:    fmt.Sprintf("unsupported UNB syntax identifier %q", synID),
			SegmentTag: "UNB",
			SegmentPos: ic.UNB.Index,
			ElementPos: 1,
			CONTRLCode: "2",
			BadValue:   synID,
		})
	}

	synVer := strings.TrimSpace(ic.SyntaxVer)
	if synVer == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_SYNTAX_VER",
			Message:      "UNB S001.0002 syntax version number is missing",
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   1,
			ComponentPos: 2,
			CONTRLCode:   "13",
		})
	} else if synVer != "1" && synVer != "2" && synVer != "3" && synVer != "4" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_INVALID_SYNTAX_VER",
			Message:      fmt.Sprintf("unsupported UNB S001.0002 syntax version %q (expected 1-4)", synVer),
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   1,
			ComponentPos: 2,
			CONTRLCode:   "2",
			BadValue:     synVer,
		})
	} else if len(ic.UNARaw) == 9 && (synVer == "1" || synVer == "2" || synVer == "3") && ic.UNARaw[7] != ' ' {
		issues = append(issues, Issue{
			Severity:   "warning",
			Code:       "WARN_UNA_RESERVED_REPSEP",
			Message:    fmt.Sprintf("UNA position 5 (%q) must be space in ISO 9735 syntax version %s; ignored as repetition separator", string(ic.UNARaw[7]), synVer),
			SegmentTag: "UNB",
			SegmentPos: ic.UNB.Index,
			CONTRLCode: "1",
			BadValue:   string(ic.UNARaw[7]),
		})
	}

	if ic.ControlRef == "" {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_MISSING_UNB_REF",
			Message:    "UNB05 interchange control reference is missing",
			SegmentTag: "UNB",
			SegmentPos: ic.UNB.Index,
			ElementPos: 5,
			CONTRLCode: "13",
		})
	}

	// Mandatory UNB S002.0004 (Sender), S003.0010 (Recipient), S004.0017/0019 (Date/Time).
	if strings.TrimSpace(ic.SenderID) == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_UNB_SENDER",
			Message:      "UNB S002.0004 sender identification is missing",
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   2,
			ComponentPos: 1,
			CONTRLCode:   "13",
		})
	}
	if strings.TrimSpace(ic.ReceiverID) == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_UNB_RECEIVER",
			Message:      "UNB S003.0010 recipient identification is missing",
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   3,
			ComponentPos: 1,
			CONTRLCode:   "13",
		})
	}
	unbDate := strings.TrimSpace(ic.UNB.CompVal(4, 0))
	unbTime := strings.TrimSpace(ic.UNB.CompVal(4, 1))
	if unbDate == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_UNB_DATE",
			Message:      "UNB S004.0017 date of preparation is missing",
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   4,
			ComponentPos: 1,
			CONTRLCode:   "13",
		})
	} else if !isValidUNBDate(unbDate, synVer) {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_INVALID_UNB_DATE",
			Message:      fmt.Sprintf("invalid UNB S004.0017 date %q for syntax version %q", unbDate, synVer),
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   4,
			ComponentPos: 1,
			CONTRLCode:   "12",
			BadValue:     unbDate,
		})
	}
	if unbTime == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_UNB_TIME",
			Message:      "UNB S004.0019 time of preparation is missing",
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   4,
			ComponentPos: 2,
			CONTRLCode:   "13",
		})
	} else if !isValidHHMM(unbTime) {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_INVALID_UNB_TIME",
			Message:      fmt.Sprintf("invalid UNB S004.0019 time %q (expected HHMM 0000-2359)", unbTime),
			SegmentTag:   "UNB",
			SegmentPos:   ic.UNB.Index,
			ElementPos:   4,
			ComponentPos: 2,
			CONTRLCode:   "12",
			BadValue:     unbTime,
		})
	}

	// 2. Charset, release-char, uppercase tag, and orphan/outside-envelope checks.
	d := ic.Delimiters
	if d.HasRelChar() {
		curMsgRef := ""
		for _, seg := range ic.Segments {
			if seg.Tag == "UNH" {
				curMsgRef = seg.ElemVal(1)
			}
			pos := seg.MsgPos
			mRef := curMsgRef
			if pos == 0 {
				pos = seg.Index
				mRef = ""
			}
			for i := 0; i < len(seg.Raw); i++ {
				if seg.Raw[i] != d.RelChar {
					continue
				}
				if i+1 >= len(seg.Raw) {
					break
				}
				next := seg.Raw[i+1]
				if next == d.RelChar || next == d.SegTerm || next == d.ElemSep || next == d.CompSep || (d.HasRepSep() && next == d.RepSep) {
					i++
					continue
				}
				issues = append(issues, Issue{
					Severity:   "error",
					Code:       "ERR_INVALID_RELEASE_SEQ",
					Message:    fmt.Sprintf("invalid release character sequence %q in %s", string([]byte{d.RelChar, next}), seg.Tag),
					SegmentTag: seg.Tag,
					SegmentPos: pos,
					CONTRLCode: "22",
					MessageRef: mRef,
					BadValue:   string([]byte{d.RelChar, next}),
				})
				i++
			}
			if seg.Tag == "UNT" || seg.Tag == "UNE" || seg.Tag == "UNZ" {
				curMsgRef = ""
			}
		}
	}

	{
		var inMsg, inGrp bool
		for _, seg := range ic.Segments {
			switch seg.Tag {
			case "UNB", "UNZ":
				inMsg = false
				inGrp = false
			case "UNG":
				inGrp = true
			case "UNE":
				if !inGrp {
					issues = append(issues, Issue{
						Severity:   "error",
						Code:       "ERR_ORPHAN_UNE",
						Message:    "orphan UNE trailer without matching UNG header",
						SegmentTag: "UNE",
						SegmentPos: seg.Index,
						CONTRLCode: "33",
					})
				}
				inGrp = false
			case "UNH":
				inMsg = true
			case "UNT":
				if !inMsg {
					issues = append(issues, Issue{
						Severity:   "error",
						Code:       "ERR_ORPHAN_UNT",
						Message:    "orphan UNT trailer without matching UNH header",
						SegmentTag: "UNT",
						SegmentPos: seg.Index,
						CONTRLCode: "33",
					})
				}
				inMsg = false
			default:
				if !inMsg {
					issues = append(issues, Issue{
						Severity:   "error",
						Code:       "ERR_OUTSIDE_ENVELOPE",
						Message:    fmt.Sprintf("segment %s appears outside any UNH..UNT message", seg.Tag),
						SegmentTag: seg.Tag,
						SegmentPos: seg.Index,
						CONTRLCode: "33",
					})
				}
			}
		}
	}

	isUNOCFamily := synID == "UNOC" || synID == "UNOD" || synID == "UNOE" || synID == "UNOF" ||
		synID == "UNOG" || synID == "UNOH" || synID == "UNOI" || synID == "UNOJ" || synID == "UNOK"
	if synID == "UNOA" || synID == "UNOB" || isUNOCFamily || synID == "UNOW" || synID == "UNOY" {
		checkStrFn := func(val string) bool { return !strings.ContainsRune(val, '\x00') }
		checkTagFn := func(tag string) bool {
			for bi := 0; bi < len(tag); bi++ {
				if tag[bi] < 'A' || tag[bi] > 'Z' {
					return false
				}
			}
			return true
		}
		lvlName := synID
		switch {
		case synID == "UNOA":
			lvlName = "UNOA level-A"
			checkStrFn = func(val string) bool {
				for bi := 0; bi < len(val); bi++ {
					if !isUNOAChar(val[bi]) {
						return false
					}
				}
				return true
			}
		case synID == "UNOB":
			lvlName = "UNOB level-B"
			checkStrFn = func(val string) bool {
				for bi := 0; bi < len(val); bi++ {
					if !isUNOBChar(val[bi]) {
						return false
					}
				}
				return true
			}
		case isUNOCFamily:
			lvlName = synID + " ISO-8859"
			checkStrFn = func(val string) bool {
				for i := 0; i < len(val); {
					r, size := utf8.DecodeRuneInString(val[i:])
					if r == utf8.RuneError && size == 1 {
						return false
					}
					if r < 0x20 || (r >= 0x7F && r <= 0x9F) {
						return false
					}
					i += size
				}
				return true
			}
		case synID == "UNOW" || synID == "UNOY":
			lvlName = synID + " UTF-8"
			checkStrFn = func(val string) bool {
				return !strings.ContainsRune(val, '\x00') && utf8.ValidString(val)
			}
		}
		curMsgRef := ""
		for _, seg := range ic.Segments {
			if seg.Tag == "UNH" {
				curMsgRef = seg.ElemVal(1)
			}
			pos := seg.MsgPos
			mRef := curMsgRef
			if pos == 0 {
				pos = seg.Index
				mRef = ""
			}
			if seg.RawTag != "" && (!checkStrFn(seg.RawTag) || !checkTagFn(seg.RawTag)) {
				issues = append(issues, Issue{
					Severity:   "error",
					Code:       "ERR_CHARSET_VIOLATION",
					Message:    fmt.Sprintf("%s character violation in segment tag %q", lvlName, seg.RawTag),
					SegmentTag: seg.Tag,
					SegmentPos: pos,
					CONTRLCode: "21",
					MessageRef: mRef,
					BadValue:   seg.RawTag,
				})
			}
			for ei, el := range seg.Elements {
				badVal := ""
				iterElementLeafValues(el, func(val string) bool {
					if !checkStrFn(val) {
						badVal = val
						return false
					}
					return true
				})
				if badVal != "" {
					issues = append(issues, Issue{
						Severity:   "error",
						Code:       "ERR_CHARSET_VIOLATION",
						Message:    fmt.Sprintf("%s character violation in %s element %d (%q)", lvlName, seg.Tag, ei+1, badVal),
						SegmentTag: seg.Tag,
						SegmentPos: pos,
						ElementPos: ei + 1,
						CONTRLCode: "21",
						MessageRef: mRef,
						BadValue:   badVal,
					})
				}
			}
			if seg.Tag == "UNT" || seg.Tag == "UNE" || seg.Tag == "UNZ" {
				curMsgRef = ""
			}
		}
	}

	// Check duplicate UNH01 message reference numbers within the interchange
	seenMsgRefs := make(map[string]bool)
	for _, m := range ic.AllMessages() {
		if m.MsgRef == "" {
			continue
		}
		if seenMsgRefs[m.MsgRef] {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_DUPLICATE_UNH_REF",
				Message:    fmt.Sprintf("duplicate UNH01 message reference %q in interchange", m.MsgRef),
				SegmentTag: "UNH",
				SegmentPos: 1,
				ElementPos: 1,
				CONTRLCode: "26",
				MessageRef: m.MsgRef,
				BadValue:   m.MsgRef,
			})
		} else {
			seenMsgRefs[m.MsgRef] = true
		}
	}

	// 3. Functional groups (UNG..UNE)
	for _, grp := range ic.Groups {
		if grp.UNE == nil {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_MISSING_UNE",
				Message:    fmt.Sprintf("functional group %q missing UNE trailer", grp.GroupRef),
				SegmentTag: "UNG",
				SegmentPos: grp.UNG.Index,
				CONTRLCode: "4",
			})
		} else {
			uneRef := grp.UNE.ElemVal(2)
			if uneRef != grp.GroupRef {
				issues = append(issues, Issue{
					Severity:   "error",
					Code:       "ERR_UNE_REF_MISMATCH",
					Message:    fmt.Sprintf("UNE02 reference %q does not match UNG05 %q", uneRef, grp.GroupRef),
					SegmentTag: "UNE",
					SegmentPos: grp.UNE.Index,
					ElementPos: 2,
					CONTRLCode: "28",
					BadValue:   uneRef,
				})
			}
			uneCount, err := strconv.Atoi(grp.UNE.ElemVal(1))
			if err != nil || uneCount != len(grp.Messages) {
				issues = append(issues, Issue{
					Severity:   "error",
					Code:       "ERR_UNE_COUNT_MISMATCH",
					Message:    fmt.Sprintf("UNE01 count %q != actual %d messages in group", grp.UNE.ElemVal(1), len(grp.Messages)),
					SegmentTag: "UNE",
					SegmentPos: grp.UNE.Index,
					ElementPos: 1,
					CONTRLCode: "29",
					BadValue:   grp.UNE.ElemVal(1),
				})
			}
		}
		if len(grp.Messages) == 0 {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_EMPTY_GROUP",
				Message:    fmt.Sprintf("functional group %q contains 0 messages", grp.GroupRef),
				SegmentTag: "UNG",
				SegmentPos: grp.UNG.Index,
				CONTRLCode: "32",
			})
		}
		grpType := strings.ToUpper(strings.TrimSpace(grp.MsgType))
		for i := range grp.Messages {
			if grpType != "" && grp.Messages[i].MsgType != "" && grp.Messages[i].MsgType != grpType {
				issues = append(issues, Issue{
					Severity:   "error",
					Code:       "ERR_GROUP_MSG_TYPE_MISMATCH",
					Message:    fmt.Sprintf("message type %q does not match functional group UNG01 %q", grp.Messages[i].MsgType, grpType),
					SegmentTag: "UNH",
					SegmentPos: 1,
					ElementPos: 2,
					CONTRLCode: "31",
					MessageRef: grp.Messages[i].MsgRef,
					BadValue:   grp.Messages[i].MsgType,
				})
			}
			issues = append(issues, validateMessage(ic, &grp.Messages[i])...)
		}
	}

	// 4. Top-level messages (without UNG)
	for i := range ic.Messages {
		issues = append(issues, validateMessage(ic, &ic.Messages[i])...)
	}

	if len(ic.Groups) > 0 && len(ic.Messages) > 0 {
		pos := ic.UNB.Index
		if ic.UNZ != nil {
			pos = ic.UNZ.Index
		}
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_MIXED_GROUPS_AND_MESSAGES",
			Message:    fmt.Sprintf("interchange mixes %d functional group(s) and %d ungrouped message(s) (prohibited by ISO 9735)", len(ic.Groups), len(ic.Messages)),
			SegmentTag: "UNZ",
			SegmentPos: pos,
			ElementPos: 1,
			CONTRLCode: "30",
		})
	}
	if len(ic.Groups) == 0 && len(ic.Messages) == 0 {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_NO_MESSAGES",
			Message:    "interchange contains 0 messages and 0 functional groups",
			SegmentTag: "UNB",
			SegmentPos: ic.UNB.Index,
			CONTRLCode: "32",
		})
	}

	// 5. UNZ trailer validation
	if ic.UNZ == nil {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_MISSING_UNZ",
			Message:    "interchange missing UNZ trailer",
			SegmentTag: "UNB",
			SegmentPos: ic.UNB.Index,
			CONTRLCode: "4",
		})
	} else {
		unzRef := ic.UNZ.ElemVal(2)
		if ic.ControlRef != "" && unzRef != ic.ControlRef {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_UNZ_REF_MISMATCH",
				Message:    fmt.Sprintf("UNZ02 reference %q does not match UNB05 %q", unzRef, ic.ControlRef),
				SegmentTag: "UNZ",
				SegmentPos: ic.UNZ.Index,
				ElementPos: 2,
				CONTRLCode: "28",
				BadValue:   unzRef,
			})
		}
		expectedUNZ := len(ic.Messages)
		if len(ic.Groups) > 0 {
			expectedUNZ = len(ic.Groups)
		}
		unzCount, err := strconv.Atoi(ic.UNZ.ElemVal(1))
		if err != nil || unzCount != expectedUNZ {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_UNZ_COUNT_MISMATCH",
				Message:    fmt.Sprintf("UNZ01 count %q != actual %d top-level units", ic.UNZ.ElemVal(1), expectedUNZ),
				SegmentTag: "UNZ",
				SegmentPos: ic.UNZ.Index,
				ElementPos: 1,
				CONTRLCode: "29",
				BadValue:   ic.UNZ.ElemVal(1),
			})
		}
	}

	return issues
}

func validateMessage(ic *Interchange, msg *Message) []Issue {
	var issues []Issue
	if msg.MsgRef == "" {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_MISSING_UNH_REF",
			Message:    "UNH01 message reference number is missing",
			SegmentTag: "UNH",
			SegmentPos: 1,
			ElementPos: 1,
			CONTRLCode: "13",
		})
	}
	if msg.MsgType == "" {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_MISSING_MSG_TYPE",
			Message:    "UNH02 message type identifier is missing",
			SegmentTag: "UNH",
			SegmentPos: 1,
			ElementPos: 2,
			CONTRLCode: "13",
			MessageRef: msg.MsgRef,
		})
	}
	if strings.TrimSpace(msg.Version) == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_MSG_VERSION",
			Message:      "UNH S009.0052 message version number is missing",
			SegmentTag:   "UNH",
			SegmentPos:   1,
			ElementPos:   2,
			ComponentPos: 2,
			CONTRLCode:   "13",
			MessageRef:   msg.MsgRef,
		})
	}
	if strings.TrimSpace(msg.Release) == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_MSG_RELEASE",
			Message:      "UNH S009.0054 message release number is missing",
			SegmentTag:   "UNH",
			SegmentPos:   1,
			ElementPos:   2,
			ComponentPos: 3,
			CONTRLCode:   "13",
			MessageRef:   msg.MsgRef,
		})
	}
	if strings.TrimSpace(msg.Agency) == "" {
		issues = append(issues, Issue{
			Severity:     "error",
			Code:         "ERR_MISSING_MSG_AGENCY",
			Message:      "UNH S009.0051 controlling agency is missing",
			SegmentTag:   "UNH",
			SegmentPos:   1,
			ElementPos:   2,
			ComponentPos: 4,
			CONTRLCode:   "13",
			MessageRef:   msg.MsgRef,
		})
	}

	if msg.UNT == nil {
		issues = append(issues, Issue{
			Severity:   "error",
			Code:       "ERR_MISSING_UNT",
			Message:    fmt.Sprintf("message %q missing UNT trailer", msg.MsgRef),
			SegmentTag: "UNH",
			SegmentPos: 1,
			CONTRLCode: "4",
			MessageRef: msg.MsgRef,
		})
	} else {
		untRef := msg.UNT.ElemVal(2)
		if msg.MsgRef != "" && untRef != msg.MsgRef {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_UNT_REF_MISMATCH",
				Message:    fmt.Sprintf("UNT02 reference %q does not match UNH01 %q", untRef, msg.MsgRef),
				SegmentTag: "UNT",
				SegmentPos: msg.UNT.MsgPos,
				ElementPos: 2,
				CONTRLCode: "28",
				MessageRef: msg.MsgRef,
				BadValue:   untRef,
			})
		}
		untCount, err := strconv.Atoi(msg.UNT.ElemVal(1))
		actualCount := len(msg.Segments)
		if err != nil || untCount != actualCount {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_UNT_COUNT_MISMATCH",
				Message:    fmt.Sprintf("UNT01 inclusive segment count %q != actual %d segments (UNH..UNT)", msg.UNT.ElemVal(1), actualCount),
				SegmentTag: "UNT",
				SegmentPos: msg.UNT.MsgPos,
				ElementPos: 1,
				CONTRLCode: "29",
				MessageRef: msg.MsgRef,
				BadValue:   msg.UNT.ElemVal(1),
			})
		}
	}

	// Common segment-level check digits across message types
	var linCount int
	var cnt2Val string
	var cnt2Pos int
	var hasVGM bool
	var vgmPositive bool
	var vgmSegPos int
	var curEqdPos int
	var curEqdID string
	var curEqdVGM bool
	var eqdCount int
	baplieCells := make(map[baplieKey]int)
	nonISOCells := make(map[string]int)

	// INVOIC reconciliation accumulators (int64 minor units, scale=2)
	var lineNetSum int64
	var hasLineNet bool
	var alcNetDelta int64
	var moa79, moa125, moa176, moa77 int64
	var hasMoa79, hasMoa125, hasMoa176, hasMoa77 bool
	var seenLIN bool
	var inSummary bool
	var inSummaryTax bool
	var curALCType string

	decMark := ic.EffectiveDecMark()
	displayDecMark := ic.Delimiters.DecMark

	for _, seg := range msg.Segments {
		switch seg.Tag {
		case "NAD":
			// NAD+BY+5412345000013::9
			if 2 <= len(seg.Elements) {
				el := seg.Elements[1]
				checkNAD := func(comps []string) {
					if len(comps) < 3 {
						return
					}
					id := comps[0]
					agency := comps[2]
					if agency == "9" && id != "" && (strings.TrimSpace(id) != id || !ValidateGLN(id)) {
						issues = append(issues, Issue{
							Severity:     "error",
							Code:         "ERR_INVALID_GLN",
							Message:      fmt.Sprintf("invalid GS1 GLN-13 Modulo-10 check digit %q in NAD", id),
							SegmentTag:   "NAD",
							SegmentPos:   seg.MsgPos,
							ElementPos:   2,
							ComponentPos: 1,
							CONTRLCode:   "12",
							MessageRef:   msg.MsgRef,
							BadValue:     id,
						})
					}
				}
				if len(el.Repetitions) > 0 {
					for _, rep := range el.Repetitions {
						checkNAD(rep)
					}
				} else {
					checkNAD(el.Components)
				}
			}
		case "LIN":
			seenLIN = true
			curALCType = ""
			linCount++
			if 3 <= len(seg.Elements) {
				el := seg.Elements[2]
				checkLIN := func(comps []string) {
					if len(comps) < 2 {
						return
					}
					gtin := comps[0]
					gtinQual := strings.ToUpper(comps[1])
					if (gtinQual == "EN" || gtinQual == "SRV" || gtinQual == "UP") && gtin != "" {
						if strings.TrimSpace(gtin) != gtin || !ValidateGTIN(gtin) {
							issues = append(issues, Issue{
								Severity:     "error",
								Code:         "ERR_INVALID_GTIN",
								Message:      fmt.Sprintf("invalid GS1 GTIN Modulo-10 check digit %q in LIN", gtin),
								SegmentTag:   "LIN",
								SegmentPos:   seg.MsgPos,
								ElementPos:   3,
								ComponentPos: 1,
								CONTRLCode:   "12",
								MessageRef:   msg.MsgRef,
								BadValue:     gtin,
							})
						}
					}
				}
				if len(el.Repetitions) > 0 {
					for _, rep := range el.Repetitions {
						checkLIN(rep)
					}
				} else {
					checkLIN(el.Components)
				}
			}
		case "GIN":
			if strings.ToUpper(seg.ElemVal(1)) == "BJ" {
				for ei := 2; ei <= len(seg.Elements); ei++ {
					el := seg.Elements[ei-1]
					checkSSCC := func(rawSSCC string) {
						if rawSSCC == "" {
							return
						}
						if strings.TrimSpace(rawSSCC) != rawSSCC {
							issues = append(issues, Issue{
								Severity:   "error",
								Code:       "ERR_INVALID_SSCC18",
								Message:    fmt.Sprintf("invalid GS1 SSCC-18 Modulo-10 check digit %q in GIN+BJ", rawSSCC),
								SegmentTag: "GIN",
								SegmentPos: seg.MsgPos,
								ElementPos: ei,
								CONTRLCode: "12",
								MessageRef: msg.MsgRef,
								BadValue:   rawSSCC,
							})
							return
						}
						if _, ok := ValidateSSCC18(rawSSCC); !ok {
							issues = append(issues, Issue{
								Severity:   "error",
								Code:       "ERR_INVALID_SSCC18",
								Message:    fmt.Sprintf("invalid GS1 SSCC-18 Modulo-10 check digit %q in GIN+BJ", rawSSCC),
								SegmentTag: "GIN",
								SegmentPos: seg.MsgPos,
								ElementPos: ei,
								CONTRLCode: "12",
								MessageRef: msg.MsgRef,
								BadValue:   rawSSCC,
							})
						}
					}
					if len(el.Repetitions) > 0 {
						for _, rep := range el.Repetitions {
							for _, comp := range rep {
								checkSSCC(comp)
							}
						}
					} else if len(el.Components) > 0 {
						for _, comp := range el.Components {
							checkSSCC(comp)
						}
					} else {
						checkSSCC(el.Unescaped)
					}
				}
			}
		case "EQD":
			if strings.ToUpper(seg.ElemVal(1)) == "CN" {
				if msg.MsgType == "VERMAS" {
					if curEqdPos > 0 && !curEqdVGM {
						issues = append(issues, Issue{
							Severity:   "error",
							Code:       "ERR_VERMAS_MISSING_VGM",
							Message:    fmt.Sprintf("VERMAS container %q requires positive MEA+AAE+VGM verified gross mass weight (> 0)", curEqdID),
							SegmentTag: "EQD",
							SegmentPos: curEqdPos,
							CONTRLCode: "13",
							MessageRef: msg.MsgRef,
							BadValue:   curEqdID,
						})
					}
					eqdCount++
					curEqdPos = seg.MsgPos
					curEqdID = seg.CompVal(2, 0)
					curEqdVGM = false
				}
				if 2 <= len(seg.Elements) {
					checkCID := func(cid string) {
						if cid == "" {
							return
						}
						strictFail := strings.TrimSpace(cid) != cid || strings.ToUpper(cid) != cid
						info, err := ValidateISO6346(cid)
						if strictFail || err != nil || !info.Valid {
							msgText := fmt.Sprintf("invalid ISO 6346 container number %q in EQD+CN", cid)
							if !strictFail && err == nil {
								msgText = fmt.Sprintf("ISO 6346 container %q check digit %c != expected %c", cid, info.CheckDigit, info.ExpectedCheckDigit)
							}
							issues = append(issues, Issue{
								Severity:     "error",
								Code:         "ERR_INVALID_ISO6346",
								Message:      msgText,
								SegmentTag:   "EQD",
								SegmentPos:   seg.MsgPos,
								ElementPos:   2,
								ComponentPos: 1,
								CONTRLCode:   "12",
								MessageRef:   msg.MsgRef,
								BadValue:     cid,
							})
						}
					}
					el := seg.Elements[1]
					if len(el.Repetitions) > 0 {
						for _, rep := range el.Repetitions {
							if len(rep) > 0 {
								checkCID(rep[0])
							}
						}
					} else {
						checkCID(seg.CompVal(2, 0))
					}
				}
			}
		case "LOC":
			if msg.MsgType == "BAPLIE" && seg.ElemVal(1) == "147" {
				coord := seg.CompVal(2, 0)
				qual := strings.TrimSpace(seg.CompVal(2, 2))
				if coord != "" {
					if qual != "" && qual != "5" {
						key := qual + "\x00" + coord
						if prevPos, exists := nonISOCells[key]; exists {
							issues = append(issues, Issue{
								Severity:     "error",
								Code:         "ERR_BAPLIE_CELL_COLLISION",
								Message:      fmt.Sprintf("BAPLIE LOC+147 stowage coordinate %s (qualifier %s) collides with occupied cell at segment %d", coord, qual, prevPos),
								SegmentTag:   "LOC",
								SegmentPos:   seg.MsgPos,
								ElementPos:   2,
								ComponentPos: 1,
								CONTRLCode:   "12",
								MessageRef:   msg.MsgRef,
								BadValue:     coord,
							})
						} else {
							nonISOCells[key] = seg.MsgPos
						}
						break
					}
					brt, err := ParseBayRowTier(coord)
					if err != nil {
						issues = append(issues, Issue{
							Severity:     "error",
							Code:         "ERR_INVALID_STOWAGE_CELL",
							Message:      err.Error(),
							SegmentTag:   "LOC",
							SegmentPos:   seg.MsgPos,
							ElementPos:   2,
							ComponentPos: 1,
							CONTRLCode:   "12",
							MessageRef:   msg.MsgRef,
							BadValue:     coord,
						})
					} else {
						bayNum, _ := strconv.Atoi(brt.Bay)
						rowNum, _ := strconv.Atoi(brt.Row)
						tierNum, _ := strconv.Atoi(brt.Tier)
						occupied := []baplieKey{{bay: bayNum, row: rowNum, tier: tierNum}}
						if bayNum%2 == 0 {
							// 40ft even bay spans adjacent odd 20ft bays (B-1 and B+1).
							occupied = append(occupied,
								baplieKey{bay: bayNum - 1, row: rowNum, tier: tierNum},
								baplieKey{bay: bayNum + 1, row: rowNum, tier: tierNum},
							)
						}
						prevPos := 0
						for _, k := range occupied {
							if p, exists := baplieCells[k]; exists {
								prevPos = p
								break
							}
						}
						if prevPos > 0 {
							issues = append(issues, Issue{
								Severity:     "error",
								Code:         "ERR_BAPLIE_CELL_COLLISION",
								Message:      fmt.Sprintf("BAPLIE LOC+147 stowage coordinate %s collides with occupied cell at segment %d", brt.Raw, prevPos),
								SegmentTag:   "LOC",
								SegmentPos:   seg.MsgPos,
								ElementPos:   2,
								ComponentPos: 1,
								CONTRLCode:   "12",
								MessageRef:   msg.MsgRef,
								BadValue:     coord,
							})
						} else {
							for _, k := range occupied {
								baplieCells[k] = seg.MsgPos
							}
						}
					}
				}
			}
		case "MEA":
			if msg.MsgType == "VERMAS" && strings.ToUpper(seg.ElemVal(1)) == "AAE" && strings.ToUpper(seg.CompVal(2, 0)) == "VGM" {
				hasVGM = true
				vgmSegPos = seg.MsgPos
				if isPositiveVGMWeight(seg.CompVal(3, 1), seg.CompVal(3, 0), decMark) {
					vgmPositive = true
					curEqdVGM = true
				}
			}
		case "CNT":
			if seg.CompVal(1, 0) == "2" {
				cnt2Val = seg.CompVal(1, 1)
				cnt2Pos = seg.MsgPos
			}
		case "UNS":
			if strings.ToUpper(seg.ElemVal(1)) == "S" {
				inSummary = true
				inSummaryTax = false
				curALCType = ""
			}
		case "ALC":
			curALCType = strings.ToUpper(seg.ElemVal(1))
			if inSummary {
				inSummaryTax = false
			}
		case "TAX":
			if inSummary {
				inSummaryTax = true
			}
		case "MOA":
			if msg.MsgType == "INVOIC" {
				qual := seg.CompVal(1, 0)
				valRaw := seg.CompVal(1, 1)
				if amt, err := ParseDecimalInt64(valRaw, decMark, 2); err != nil {
					if strings.TrimSpace(valRaw) != "" {
						issues = append(issues, Issue{
							Severity:     "error",
							Code:         "ERR_INVALID_NUMERIC",
							Message:      fmt.Sprintf("invalid numeric amount %q in MOA+%s: %v", valRaw, qual, err),
							SegmentTag:   "MOA",
							SegmentPos:   seg.MsgPos,
							ElementPos:   1,
							ComponentPos: 2,
							CONTRLCode:   "12",
							MessageRef:   msg.MsgRef,
							BadValue:     valRaw,
						})
					}
				} else {
					if !inSummary {
						if qual == "203" {
							lineNetSum += amt
							hasLineNet = true
						} else if (qual == "8" || qual == "23" || qual == "204") && !seenLIN {
							if curALCType == "C" || (curALCType == "" && qual == "23") {
								alcNetDelta += amt
							} else if curALCType == "A" || (curALCType == "" && qual == "204") {
								alcNetDelta -= amt
							}
						}
					} else {
						switch qual {
						case "8", "23", "204":
							if curALCType == "C" || (curALCType == "" && qual == "23") {
								alcNetDelta += amt
							} else if curALCType == "A" || (curALCType == "" && qual == "204") {
								alcNetDelta -= amt
							}
						case "79":
							moa79 = amt
							hasMoa79 = true
						case "125":
							if !inSummaryTax {
								moa125 = amt
								hasMoa125 = true
							}
						case "176":
							moa176 = amt
							hasMoa176 = true
						case "77":
							moa77 = amt
							hasMoa77 = true
						}
					}
				}
			}
		}
	}

	if msg.MsgType == "DESADV" {
		cpsTree := BuildCPSTree(msg)
		issues = append(issues, cpsTree.Issues...)
	}

	if msg.MsgType == "ORDERS" && cnt2Val != "" {
		if c, err := strconv.Atoi(cnt2Val); err == nil && c != linCount {
			issues = append(issues, Issue{
				Severity:     "warning",
				Code:         "WARN_ORDERS_CNT_MISMATCH",
				Message:      fmt.Sprintf("CNT+2 line count %d != actual %d LIN segments", c, linCount),
				SegmentTag:   "CNT",
				SegmentPos:   cnt2Pos,
				ElementPos:   1,
				ComponentPos: 2,
				MessageRef:   msg.MsgRef,
				BadValue:     cnt2Val,
			})
		}
	}

	if msg.MsgType == "VERMAS" {
		if eqdCount > 0 {
			if curEqdPos > 0 && !curEqdVGM {
				issues = append(issues, Issue{
					Severity:   "error",
					Code:       "ERR_VERMAS_MISSING_VGM",
					Message:    fmt.Sprintf("VERMAS container %q requires positive MEA+AAE+VGM verified gross mass weight (> 0)", curEqdID),
					SegmentTag: "EQD",
					SegmentPos: curEqdPos,
					CONTRLCode: "13",
					MessageRef: msg.MsgRef,
					BadValue:   curEqdID,
				})
			}
		} else if !hasVGM || !vgmPositive {
			pos := vgmSegPos
			if pos == 0 {
				pos = 1
			}
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_VERMAS_MISSING_VGM",
				Message:    "VERMAS requires positive MEA+AAE+VGM verified gross mass weight (> 0)",
				SegmentTag: "MEA",
				SegmentPos: pos,
				CONTRLCode: "13",
				MessageRef: msg.MsgRef,
			})
		}
	}

	if msg.MsgType == "INVOIC" && hasLineNet {
		expectedTaxable := lineNetSum + alcNetDelta
		if hasMoa79 {
			diff := lineNetSum - moa79
			if diff < 0 {
				diff = -diff
			}
			if diff > 1 {
				issues = append(issues, Issue{
					Severity:   "warning",
					Code:       "WARN_INVOIC_MOA_IMBALANCE",
					Message:    fmt.Sprintf("INVOIC MOA+79 (%s) != sum(MOA+203) (%s)", FormatDecimalInt64(moa79, displayDecMark, 2), FormatDecimalInt64(lineNetSum, displayDecMark, 2)),
					SegmentTag: "MOA",
					MessageRef: msg.MsgRef,
				})
			}
		}
		if hasMoa125 {
			diff125 := expectedTaxable - moa125
			if diff125 < 0 {
				diff125 = -diff125
			}
			if diff125 > 1 {
				issues = append(issues, Issue{
					Severity:   "warning",
					Code:       "WARN_INVOIC_MOA_IMBALANCE",
					Message:    fmt.Sprintf("INVOIC MOA+125 (%s) != sum(MOA+203) + header ALC (%s)", FormatDecimalInt64(moa125, displayDecMark, 2), FormatDecimalInt64(expectedTaxable, displayDecMark, 2)),
					SegmentTag: "MOA",
					MessageRef: msg.MsgRef,
				})
			}
		}
		if hasMoa125 && hasMoa176 && hasMoa77 {
			diff := (moa125 + moa176) - moa77
			if diff < 0 {
				diff = -diff
			}
			if diff > 1 {
				issues = append(issues, Issue{
					Severity:   "warning",
					Code:       "WARN_INVOIC_MOA_IMBALANCE",
					Message:    fmt.Sprintf("INVOIC MOA+125 + MOA+176 (%s) != MOA+77 (%s)", FormatDecimalInt64(moa125+moa176, displayDecMark, 2), FormatDecimalInt64(moa77, displayDecMark, 2)),
					SegmentTag: "MOA",
					MessageRef: msg.MsgRef,
				})
			}
		}
	}

	return issues
}

// BuildCPSTree constructs and validates the DESADV CPS packing hierarchy DAG.
func BuildCPSTree(msg *Message) *CPSTree {
	tree := &CPSTree{
		NodesByID: make(map[string]*CPSNode),
	}
	if msg == nil {
		return tree
	}

	var nodes []*CPSNode
	var cur *CPSNode

	for _, seg := range msg.Segments {
		switch seg.Tag {
		case "CPS":
			id := strings.TrimSpace(seg.ElemVal(1))
			parentID := strings.TrimSpace(seg.ElemVal(2))
			lvl := strings.TrimSpace(seg.ElemVal(3))
			node := &CPSNode{
				ID:             id,
				ParentID:       parentID,
				PackagingLevel: lvl,
				SegmentPos:     seg.MsgPos,
			}
			if id == "" {
				tree.Issues = append(tree.Issues, Issue{
					Severity:   "error",
					Code:       "ERR_CPS_MISSING_ID",
					Message:    "CPS01 hierarchical ID is missing",
					SegmentTag: "CPS",
					SegmentPos: seg.MsgPos,
					ElementPos: 1,
					CONTRLCode: "13",
					MessageRef: msg.MsgRef,
				})
			} else if _, dup := tree.NodesByID[id]; dup {
				tree.Issues = append(tree.Issues, Issue{
					Severity:   "error",
					Code:       "ERR_CPS_DUPLICATE_ID",
					Message:    fmt.Sprintf("duplicate CPS hierarchical ID %q", id),
					SegmentTag: "CPS",
					SegmentPos: seg.MsgPos,
					ElementPos: 1,
					CONTRLCode: "12",
					MessageRef: msg.MsgRef,
					BadValue:   id,
				})
			} else {
				tree.NodesByID[id] = node
			}
			nodes = append(nodes, node)
			cur = node
		case "GIN":
			if cur != nil && strings.ToUpper(seg.ElemVal(1)) == "BJ" {
				for ei := 2; ei <= len(seg.Elements); ei++ {
					if v := seg.CompVal(ei, 0); v != "" {
						cur.SSCC18s = append(cur.SSCC18s, v)
					}
				}
			}
		case "LIN":
			if cur != nil {
				if g := seg.CompVal(3, 0); g != "" {
					cur.GTINs = append(cur.GTINs, g)
				}
			}
		case "QTY":
			if cur != nil && seg.CompVal(1, 0) == "12" {
				cur.QtyTotal = seg.CompVal(1, 1)
			}
		}
	}

	tree.NodeCount = len(nodes)
	for _, n := range nodes {
		if n.ParentID == "" {
			tree.Roots = append(tree.Roots, n)
			continue
		}
		if n.ParentID == n.ID {
			tree.Issues = append(tree.Issues, Issue{
				Severity:   "error",
				Code:       "ERR_CPS_CYCLE",
				Message:    fmt.Sprintf("CPS node %q references itself as parent", n.ID),
				SegmentTag: "CPS",
				SegmentPos: n.SegmentPos,
				ElementPos: 2,
				CONTRLCode: "12",
				MessageRef: msg.MsgRef,
				BadValue:   n.ParentID,
			})
			tree.OrphanNodes = append(tree.OrphanNodes, n)
			continue
		}
		parent, ok := tree.NodesByID[n.ParentID]
		if !ok {
			tree.Issues = append(tree.Issues, Issue{
				Severity:   "error",
				Code:       "ERR_CPS_ORPHAN_PARENT",
				Message:    fmt.Sprintf("CPS node %q references missing parent CPS %q", n.ID, n.ParentID),
				SegmentTag: "CPS",
				SegmentPos: n.SegmentPos,
				ElementPos: 2,
				CONTRLCode: "12",
				MessageRef: msg.MsgRef,
				BadValue:   n.ParentID,
			})
			tree.OrphanNodes = append(tree.OrphanNodes, n)
			continue
		}
		parent.Children = append(parent.Children, n)
		// Monotonic nesting check: outer (3) should not be nested under inner (1).
		if parent.PackagingLevel == "1" && n.PackagingLevel == "3" {
			tree.Issues = append(tree.Issues, Issue{
				Severity:   "warning",
				Code:       "WARN_CPS_INVERTED_LEVEL",
				Message:    fmt.Sprintf("CPS node %q (level 3 outer) nested under parent %q (level 1 inner)", n.ID, parent.ID),
				SegmentTag: "CPS",
				SegmentPos: n.SegmentPos,
				ElementPos: 3,
				MessageRef: msg.MsgRef,
				BadValue:   n.PackagingLevel,
			})
		}
	}

	// Cycle detection using 3-color DFS
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[*CPSNode]int, len(nodes))
	var dfs func(n *CPSNode)
	dfs = func(n *CPSNode) {
		state[n] = visiting
		for _, ch := range n.Children {
			if state[ch] == visiting {
				tree.Issues = append(tree.Issues, Issue{
					Severity:   "error",
					Code:       "ERR_CPS_CYCLE",
					Message:    fmt.Sprintf("cycle detected in CPS hierarchy involving %q -> %q", n.ID, ch.ID),
					SegmentTag: "CPS",
					SegmentPos: ch.SegmentPos,
					ElementPos: 2,
					CONTRLCode: "12",
					MessageRef: msg.MsgRef,
					BadValue:   ch.ParentID,
				})
				continue
			}
			if state[ch] == unvisited {
				dfs(ch)
			}
		}
		state[n] = visited
	}
	for _, n := range nodes {
		if state[n] == unvisited {
			dfs(n)
		}
	}

	return tree
}

// RenderCPSTreeASCII renders an ASCII hierarchy diagram for DESADV CPS trees.
func RenderCPSTreeASCII(msg *Message, tree *CPSTree) string {
	if msg == nil || tree == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DESADV %s (ref %s) — %d CPS nodes\n", msg.Version+msg.Release, msg.MsgRef, tree.NodeCount)
	seen := make(map[*CPSNode]bool)
	var walk func(n *CPSNode, prefix string, isLast bool, depth int)
	walk = func(n *CPSNode, prefix string, isLast bool, depth int) {
		if depth > 64 || seen[n] {
			return
		}
		seen[n] = true
		conn := "├── "
		nextPref := prefix + "│   "
		if isLast {
			conn = "└── "
			nextPref = prefix + "    "
		}
		if depth == 0 {
			conn = ""
			nextPref = " "
		}
		lvlLabel := "hierarchy"
		switch n.PackagingLevel {
		case "1":
			lvlLabel = "inner"
		case "3":
			lvlLabel = "outer"
		case "4":
			lvlLabel = "flat"
		}
		b.WriteString(prefix)
		b.WriteString(conn)
		b.WriteString("[CPS#")
		b.WriteString(n.ID)
		b.WriteString("] (")
		b.WriteString(lvlLabel)
		b.WriteByte(')')
		for _, s := range n.SSCC18s {
			_, ok := ValidateSSCC18(s)
			tag := "MOD10 OK"
			if !ok {
				tag = "MOD10 ERR"
			}
			b.WriteString(" | SSCC:")
			b.WriteString(s)
			b.WriteString(" [")
			b.WriteString(tag)
			b.WriteByte(']')
		}
		for _, g := range n.GTINs {
			b.WriteString(" | GTIN:")
			b.WriteString(g)
		}
		if n.QtyTotal != "" {
			b.WriteString(" | QTY:")
			b.WriteString(n.QtyTotal)
		}
		b.WriteByte('\n')
		for i, ch := range n.Children {
			walk(ch, nextPref, i == len(n.Children)-1, depth+1)
		}
	}
	for i, r := range tree.Roots {
		walk(r, "", i == len(tree.Roots)-1, 0)
	}
	if len(tree.OrphanNodes) > 0 {
		b.WriteString("Orphaned CPS nodes:\n")
		for _, o := range tree.OrphanNodes {
			fmt.Fprintf(&b, "  [!] CPS#%s -> missing parent %q\n", o.ID, o.ParentID)
		}
	}
	return b.String()
}

// ParseBayRowTier parses an ISO 9711 stowage cell coordinate (6-digit BAPLIE 2.2 or 7-digit BAPLIE 3.1).
func ParseBayRowTier(coord string) (BayRowTier, error) {
	c := strings.TrimSpace(coord)
	for i := 0; i < len(c); i++ {
		if c[i] < '0' || c[i] > '9' {
			return BayRowTier{}, fmt.Errorf("invalid ISO 9711 stowage coordinate %q: must be 6 or 7 ASCII digits", coord)
		}
	}
	var brt BayRowTier
	switch len(c) {
	case 6:
		brt = BayRowTier{Raw: c, Format: "2.2", Bay: c[0:2], Row: c[2:4], Tier: c[4:6]}
	case 7:
		brt = BayRowTier{Raw: c, Format: "3.1", Bay: c[0:3], Row: c[3:5], Tier: c[5:7]}
	default:
		return BayRowTier{}, fmt.Errorf("invalid ISO 9711 stowage coordinate %q: expected 6 (2.2) or 7 (3.1) digits", coord)
	}
	bayNum, _ := strconv.Atoi(brt.Bay)
	if bayNum <= 0 {
		return BayRowTier{}, fmt.Errorf("invalid ISO 9711 stowage coordinate %q: bay must be > 00", coord)
	}
	tierNum, _ := strconv.Atoi(brt.Tier)
	if tierNum <= 0 || tierNum%2 != 0 {
		return BayRowTier{}, fmt.Errorf("invalid ISO 9711 stowage coordinate %q: tier must be even and > 00", coord)
	}
	if tierNum >= 80 {
		brt.Hold = "deck"
	} else {
		brt.Hold = "underdeck"
	}
	return brt, nil
}

type baplieKey struct {
	bay, row, tier int
}

func isValidUNBDate(raw, synVer string) bool {
	var year, month, day int
	switch {
	case synVer == "4":
		if len(raw) != 8 {
			return false
		}
		for i := 0; i < 8; i++ {
			if raw[i] < '0' || raw[i] > '9' {
				return false
			}
		}
		year, _ = strconv.Atoi(raw[0:4])
		month, _ = strconv.Atoi(raw[4:6])
		day, _ = strconv.Atoi(raw[6:8])
	default:
		if len(raw) != 6 {
			return false
		}
		for i := 0; i < 6; i++ {
			if raw[i] < '0' || raw[i] > '9' {
				return false
			}
		}
		yy, _ := strconv.Atoi(raw[0:2])
		if yy >= 70 {
			year = 1900 + yy
		} else {
			year = 2000 + yy
		}
		month, _ = strconv.Atoi(raw[2:4])
		day, _ = strconv.Atoi(raw[4:6])
	}
	if month < 1 || month > 12 || day < 1 {
		return false
	}
	maxDay := 31
	switch month {
	case 4, 6, 9, 11:
		maxDay = 30
	case 2:
		if (year%4 == 0 && year%100 != 0) || year%400 == 0 {
			maxDay = 29
		} else {
			maxDay = 28
		}
	}
	return day <= maxDay
}

func isValidHHMM(raw string) bool {
	if len(raw) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	hh, _ := strconv.Atoi(raw[0:2])
	mm, _ := strconv.Atoi(raw[2:4])
	return hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59
}

func isPositiveVGMWeight(raw, uom string, decMark byte) bool {
	var scale int
	var minVal int64 = 1
	switch strings.ToUpper(strings.TrimSpace(uom)) {
	case "KGM", "KG":
		scale = 2
	case "TNE", "TON":
		scale = 5
	case "LBR", "LBS":
		scale = 4
	case "GRM", "G":
		scale = 0
		minVal = 10
	default:
		return false
	}
	v, err := ParseDecimalInt64(raw, decMark, scale)
	return err == nil && v >= minVal
}

// RenderBAPLIEASCII renders a stowage cell summary table for a BAPLIE message.
func RenderBAPLIEASCII(msg *Message) string {
	if msg == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "BAPLIE (%s:%s) Stowage Plan (ref %s)\n", msg.Version, msg.Release, msg.MsgRef)
	var curLoc string
	var curQual string
	var curPos int
	seenCells := make(map[baplieKey]int)
	seenNonISO := make(map[string]int)
	count := 0
	for _, seg := range msg.Segments {
		switch seg.Tag {
		case "LOC":
			if seg.ElemVal(1) == "147" {
				curLoc = seg.CompVal(2, 0)
				curQual = strings.TrimSpace(seg.CompVal(2, 2))
				curPos = seg.MsgPos
			}
		case "EQD":
			if strings.ToUpper(seg.ElemVal(1)) == "CN" && curLoc != "" {
				cid := seg.CompVal(2, 0)
				locDesc := curLoc
				coll := ""
				if curQual != "" && curQual != "5" {
					locDesc = fmt.Sprintf("%s (qual %s)", curLoc, curQual)
					nkey := curQual + "\x00" + curLoc
					if prev, dup := seenNonISO[nkey]; dup {
						coll = fmt.Sprintf(" [COLLISION with seg %d]", prev)
					} else {
						seenNonISO[nkey] = curPos
					}
				} else {
					brt, err := ParseBayRowTier(curLoc)
					if err == nil {
						locDesc = fmt.Sprintf("%s (Bay %s Row %s Tier %s, %s)", brt.Raw, brt.Bay, brt.Row, brt.Tier, brt.Hold)
						bayNum, _ := strconv.Atoi(brt.Bay)
						rowNum, _ := strconv.Atoi(brt.Row)
						tierNum, _ := strconv.Atoi(brt.Tier)
						occupied := []baplieKey{{bay: bayNum, row: rowNum, tier: tierNum}}
						if bayNum%2 == 0 {
							occupied = append(occupied,
								baplieKey{bay: bayNum - 1, row: rowNum, tier: tierNum},
								baplieKey{bay: bayNum + 1, row: rowNum, tier: tierNum},
							)
						}
						prev := 0
						for _, k := range occupied {
							if p, dup := seenCells[k]; dup {
								prev = p
								break
							}
						}
						if prev > 0 {
							coll = fmt.Sprintf(" [COLLISION with seg %d]", prev)
						} else {
							for _, k := range occupied {
								seenCells[k] = curPos
							}
						}
					} else {
						nkey := curQual + "\x00" + curLoc
						if prev, dup := seenNonISO[nkey]; dup {
							coll = fmt.Sprintf(" [COLLISION with seg %d]", prev)
						} else {
							seenNonISO[nkey] = curPos
						}
					}
				}
				isoStatus := "ISO6346 ERR"
				if info, err := ValidateISO6346(cid); err == nil && info.Valid {
					isoStatus = "ISO6346 OK"
				}
				fmt.Fprintf(&b, "  - Cell %s -> %s [%s]%s\n", locDesc, cid, isoStatus, coll)
				count++
				curLoc = ""
				curQual = ""
			}
		}
	}
	if count == 0 {
		b.WriteString("  (no LOC+147 / EQD+CN stowage entries found)\n")
	}
	return b.String()
}
