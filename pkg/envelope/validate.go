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

	// 2. Charset validation on raw segment tags and leaf component values
	if synID == "UNOA" || synID == "UNOB" || synID == "UNOW" || synID == "UNOY" {
		checkStrFn := func(val string) bool { return !strings.ContainsRune(val, '\x00') }
		lvlName := synID
		switch synID {
		case "UNOA":
			lvlName = "UNOA level-A"
			checkStrFn = func(val string) bool {
				for bi := 0; bi < len(val); bi++ {
					if !isUNOAChar(val[bi]) {
						return false
					}
				}
				return true
			}
		case "UNOB":
			lvlName = "UNOB level-B"
			checkStrFn = func(val string) bool {
				for bi := 0; bi < len(val); bi++ {
					if !isUNOBChar(val[bi]) {
						return false
					}
				}
				return true
			}
		case "UNOW", "UNOY":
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
			if seg.RawTag != "" && !checkStrFn(seg.RawTag) {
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
			if grp.GroupRef != "" && uneRef != grp.GroupRef {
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
		for i := range grp.Messages {
			issues = append(issues, validateMessage(ic, &grp.Messages[i])...)
		}
	}

	// 4. Top-level messages (without UNG)
	for i := range ic.Messages {
		issues = append(issues, validateMessage(ic, &ic.Messages[i])...)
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
		if len(ic.Groups) > 0 && len(ic.Messages) > 0 {
			issues = append(issues, Issue{
				Severity:   "error",
				Code:       "ERR_MIXED_GROUPS_AND_MESSAGES",
				Message:    fmt.Sprintf("interchange mixes %d functional group(s) and %d ungrouped message(s) (prohibited by ISO 9735)", len(ic.Groups), len(ic.Messages)),
				SegmentTag: "UNZ",
				SegmentPos: ic.UNZ.Index,
				ElementPos: 1,
				CONTRLCode: "15",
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
	var curALCType string

	decMark := ic.EffectiveDecMark()
	displayDecMark := ic.Delimiters.DecMark

	for _, seg := range msg.Segments {
		switch seg.Tag {
		case "NAD":
			// NAD+BY+5412345000013::9
			id := seg.CompVal(2, 0)
			agency := seg.CompVal(2, 2)
			if agency == "9" && id != "" && !ValidateGLN(id) {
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
		case "LIN":
			seenLIN = true
			curALCType = ""
			linCount++
			gtin := seg.CompVal(3, 0)
			gtinQual := strings.ToUpper(seg.CompVal(3, 1))
			if (gtinQual == "EN" || gtinQual == "SRV" || gtinQual == "UP") && gtin != "" {
				if !ValidateGTIN(gtin) {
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
		case "GIN":
			if strings.ToUpper(seg.ElemVal(1)) == "BJ" {
				for ei := 2; ei <= len(seg.Elements); ei++ {
					rawSSCC := seg.CompVal(ei, 0)
					if rawSSCC == "" {
						continue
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
				cid := seg.CompVal(2, 0)
				if cid != "" {
					info, err := ValidateISO6346(cid)
					if err != nil || !info.Valid {
						msgText := fmt.Sprintf("invalid ISO 6346 container number %q in EQD+CN", cid)
						if err == nil {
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
				curALCType = ""
			}
		case "ALC":
			curALCType = strings.ToUpper(seg.ElemVal(1))
		case "MOA":
			if msg.MsgType == "INVOIC" {
				qual := seg.CompVal(1, 0)
				valRaw := seg.CompVal(1, 1)
				if amt, err := ParseDecimalInt64(valRaw, decMark, 2); err == nil {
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
							moa125 = amt
							hasMoa125 = true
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

func isPositiveVGMWeight(raw, uom string, decMark byte) bool {
	scale := 2
	switch strings.ToUpper(strings.TrimSpace(uom)) {
	case "TNE", "TON":
		scale = 5
	case "LBR", "LBS":
		scale = 4
	case "GRM":
		scale = 0
	}
	v, err := ParseDecimalInt64(raw, decMark, scale)
	return err == nil && v > 0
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
