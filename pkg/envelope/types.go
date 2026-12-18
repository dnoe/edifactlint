package envelope

import (
	"errors"
	"sort"
	"strings"
)

var (
	// ErrInvalidInterchange is returned when input does not start with a valid UNA/UNB EDIFACT interchange.
	ErrInvalidInterchange = errors.New("invalid EDIFACT interchange: expected UNA or UNB at stream start")
	// ErrLimitsExceeded is returned when an interchange exceeds configured safety limits.
	ErrLimitsExceeded = errors.New("EDIFACT interchange exceeds safety limits")
)

// Limits bounds parsing memory and CPU on untrusted payloads.
type Limits struct {
	MaxBytes       int
	MaxSegments    int
	MaxElemsPerSeg int
	MaxElemBytes   int
	MaxTotalElems  int
}

// DefaultLimits returns conservative production bounds (10 MiB, 200k segments).
func DefaultLimits() Limits {
	return Limits{
		MaxBytes:       10 << 20,
		MaxSegments:    200_000,
		MaxElemsPerSeg: 512,
		MaxElemBytes:   64 << 10,
		MaxTotalElems:  1_000_000,
	}
}

// Delimiters holds the active ISO 9735 service string characters for an interchange.
type Delimiters struct {
	CompSep   byte   `json:"comp_sep"`
	ElemSep   byte   `json:"elem_sep"`
	DecMark   byte   `json:"dec_mark"`
	RelChar   byte   `json:"rel_char"`
	RepSep    byte   `json:"rep_sep"`
	SegTerm   byte   `json:"seg_term"`
	HasUNA    bool   `json:"has_una"`
	SyntaxID  string `json:"syntax_id,omitempty"`
	SyntaxVer string `json:"syntax_ver,omitempty"`
}

// HasRelChar reports whether a release/escape character is active (not 0 or space ' ').
func (d Delimiters) HasRelChar() bool {
	return d.RelChar != 0 && d.RelChar != ' '
}

// HasRepSep reports whether a repeating-element separator is active (not 0 or space ' ').
func (d Delimiters) HasRepSep() bool {
	return d.RepSep != 0 && d.RepSep != ' '
}

// DefaultDelimiters returns standard ISO 9735 Level A/B/C defaults (UNA:+.? ').
func DefaultDelimiters() Delimiters {
	return Delimiters{
		CompSep: ':',
		ElemSep: '+',
		DecMark: '.',
		RelChar: '?',
		RepSep:  ' ',
		SegTerm: '\'',
	}
}

// Element represents a single data element inside a segment, supporting repetitions and components.
type Element struct {
	Raw         string     `json:"raw"`
	Unescaped   string     `json:"value"`
	Components  []string   `json:"components,omitempty"`
	Repetitions [][]string `json:"repetitions,omitempty"`
}

// Value returns the primary unescaped value (first component of first repetition).
func (e Element) Value() string {
	if len(e.Repetitions) > 0 && len(e.Repetitions[0]) > 0 {
		return e.Repetitions[0][0]
	}
	if len(e.Components) > 0 {
		return e.Components[0]
	}
	return e.Unescaped
}

// Comp returns the 0-based component of the first repetition, or "" if out of bounds.
func (e Element) Comp(i int) string {
	if i < 0 {
		return ""
	}
	if len(e.Repetitions) > 0 {
		if i < len(e.Repetitions[0]) {
			return e.Repetitions[0][i]
		}
		return ""
	}
	if len(e.Components) > 0 {
		if i < len(e.Components) {
			return e.Components[i]
		}
		return ""
	}
	if i == 0 {
		return e.Unescaped
	}
	return ""
}

// Rep returns the r-th repetition, c-th component (both 0-based), or "" if out of bounds.
func (e Element) Rep(r, c int) string {
	if r < 0 || c < 0 || r >= len(e.Repetitions) || c >= len(e.Repetitions[r]) {
		return ""
	}
	return e.Repetitions[r][c]
}

// Segment represents one parsed EDIFACT segment.
type Segment struct {
	Tag         string    `json:"tag"`
	RawTag      string    `json:"-"`
	Elements    []Element `json:"elements,omitempty"`
	Raw         []byte    `json:"-"`
	Index       int       `json:"index"`        // 1-based segment index in interchange (excluding UNA)
	MsgPos      int       `json:"msg_pos"`      // 1-based segment index within UNH..UNT (UNH = 1), 0 if envelope
	StartOffset int       `json:"start_offset"` // Byte offset in normalized input
	EndOffset   int       `json:"end_offset"`   // Byte offset after segment terminator (before trailing CR/LF)
}

// Elem returns the 1-based element (1 = first element after Tag), or empty Element.
func (s Segment) Elem(pos int) Element {
	idx := pos - 1
	if idx < 0 || idx >= len(s.Elements) {
		return Element{}
	}
	return s.Elements[idx]
}

// ElemVal returns the primary value of the 1-based element position.
func (s Segment) ElemVal(pos int) string {
	return s.Elem(pos).Value()
}

// CompVal returns the 0-based component of the 1-based element position.
func (s Segment) CompVal(pos, comp int) string {
	return s.Elem(pos).Comp(comp)
}

// Message represents a single UNH..UNT transaction message.
type Message struct {
	UNH         Segment   `json:"unh"`
	UNT         *Segment  `json:"unt,omitempty"`
	MsgRef      string    `json:"msg_ref"`
	MsgType     string    `json:"msg_type"`
	Version     string    `json:"version"`
	Release     string    `json:"release"`
	Agency      string    `json:"agency"`
	AssocCode   string    `json:"assoc_code,omitempty"`
	Segments    []Segment `json:"segments"`
	ByteLen     int       `json:"byte_len"`
	StartOffset int       `json:"start_offset"`
	EndOffset   int       `json:"end_offset"`
	GroupRef    string    `json:"group_ref,omitempty"`
}

// FunctionalGroup represents an optional UNG..UNE group.
type FunctionalGroup struct {
	UNG      Segment   `json:"ung"`
	UNE      *Segment  `json:"une,omitempty"`
	GroupRef string    `json:"group_ref"`
	MsgType  string    `json:"msg_type"`
	Messages []Message `json:"messages"`
}

// Interchange represents a single UNA/UNB..UNZ interchange.
type Interchange struct {
	Delimiters      Delimiters        `json:"delimiters"`
	UNARaw          []byte            `json:"-"`
	UNB             Segment           `json:"unb"`
	UNZ             *Segment          `json:"unz,omitempty"`
	SenderID        string            `json:"sender_id"`
	SenderQual      string            `json:"sender_qual,omitempty"`
	SenderRouting   string            `json:"sender_routing,omitempty"`
	ReceiverID      string            `json:"receiver_id"`
	ReceiverQual    string            `json:"receiver_qual,omitempty"`
	ReceiverRouting string            `json:"receiver_routing,omitempty"`
	ControlRef      string            `json:"control_ref"`
	SyntaxID        string            `json:"syntax_id"`
	SyntaxVer       string            `json:"syntax_ver"`
	Groups          []FunctionalGroup `json:"groups,omitempty"`
	Messages        []Message         `json:"messages,omitempty"` // Top-level messages when UNG is absent (or all messages flattened via AllMessages)
	Segments        []Segment         `json:"-"`
	Raw             []byte            `json:"-"`
}

// EffectiveDecMark returns the active decimal mark for numeric parsing:
// 0 means either '.' or ',' is accepted (when UNA is omitted, UNA3 is space, or SyntaxVer == "4").
func (ic *Interchange) EffectiveDecMark() byte {
	if ic == nil || !ic.Delimiters.HasUNA || strings.TrimSpace(ic.SyntaxVer) == "4" {
		return 0
	}
	if len(ic.UNARaw) == 9 && ic.UNARaw[5] == ' ' {
		return 0
	}
	if ic.Delimiters.DecMark != '.' && ic.Delimiters.DecMark != ',' {
		return '.'
	}
	return ic.Delimiters.DecMark
}

// AllMessages returns all messages in the interchange in stream order.
func (ic *Interchange) AllMessages() []Message {
	if ic == nil {
		return nil
	}
	if len(ic.Groups) == 0 {
		return ic.Messages[:len(ic.Messages):len(ic.Messages)]
	}
	total := len(ic.Messages)
	for i := range ic.Groups {
		total += len(ic.Groups[i].Messages)
	}
	out := make([]Message, 0, total)
	out = append(out, ic.Messages...)
	for i := range ic.Groups {
		out = append(out, ic.Groups[i].Messages...)
	}
	if len(ic.Messages) > 0 && len(ic.Groups) > 0 {
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].UNH.Index != out[j].UNH.Index {
				return out[i].UNH.Index < out[j].UNH.Index
			}
			return out[i].StartOffset < out[j].StartOffset
		})
	}
	return out
}

// Issue represents a structural, syntax, or domain validation diagnostic.
type Issue struct {
	Severity     string `json:"severity"` // "error" or "warning"
	Code         string `json:"code"`
	Message      string `json:"message"`
	SegmentTag   string `json:"segment_tag,omitempty"`
	SegmentPos   int    `json:"segment_pos,omitempty"`   // 1-based position inside message (UNH=1) or interchange
	ElementPos   int    `json:"element_pos,omitempty"`   // 1-based element index
	ComponentPos int    `json:"component_pos,omitempty"` // 1-based component index
	CONTRLCode   string `json:"contrl_code,omitempty"`   // ISO 9735 syntax error code (1..43)
	MessageRef   string `json:"message_ref,omitempty"`
	BadValue     string `json:"bad_value,omitempty"`
}

// CPSNode represents one node in a DESADV CPS packing hierarchy.
type CPSNode struct {
	ID             string     `json:"id"`
	ParentID       string     `json:"parent_id,omitempty"`
	PackagingLevel string     `json:"packaging_level,omitempty"` // 1=inner, 3=outer, 4=no hierarchy
	SegmentPos     int        `json:"segment_pos"`
	SSCC18s        []string   `json:"sscc18s,omitempty"`
	GTINs          []string   `json:"gtins,omitempty"`
	QtyTotal       string     `json:"qty_total,omitempty"`
	Children       []*CPSNode `json:"children,omitempty"`
}

// CPSTree holds the validated DESADV CPS hierarchy and diagnostics.
type CPSTree struct {
	Roots       []*CPSNode          `json:"roots,omitempty"`
	OrphanNodes []*CPSNode          `json:"orphan_nodes,omitempty"`
	NodesByID   map[string]*CPSNode `json:"-"`
	Issues      []Issue             `json:"issues,omitempty"`
	NodeCount   int                 `json:"node_count"`
}

// BayRowTier holds a parsed ISO 9711 LOC+147 vessel stowage coordinate.
type BayRowTier struct {
	Raw    string `json:"raw"`
	Format string `json:"format"` // "2.2" (6 digits) or "3.1" (7 digits)
	Bay    string `json:"bay"`
	Row    string `json:"row"`
	Tier   string `json:"tier"`
	Hold   string `json:"hold"` // "deck" or "underdeck"
}
