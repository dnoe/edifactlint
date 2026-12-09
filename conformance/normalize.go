package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/dnoe/edifactlint/pkg/envelope"
)

var reqIDRegexp = regexp.MustCompile(`^req_[a-zA-Z0-9]+$`)

// NormalizeParseResponse strips volatile request_id, parse_time_us, and normalizes embedded ack timestamps.
func NormalizeParseResponse(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if rid, ok := m["request_id"].(string); ok {
		if !reqIDRegexp.MatchString(rid) {
			return nil, fmt.Errorf("invalid request_id format %q", rid)
		}
		m["request_id"] = "<REQ_ID>"
	}
	if _, ok := m["parse_time_us"]; ok {
		m["parse_time_us"] = "<PARSE_US>"
	}
	if ackRaw, ok := m["ack_edifact"].(string); ok && ackRaw != "" {
		normAck, err := NormalizeAckEDIFACT(ackRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid ack_edifact: %w", err)
		}
		m["ack_edifact"] = normAck
	}
	return m, nil
}

// NormalizeAckEDIFACT validates a synthesized CONTRL/APERAK message via pkg/envelope and
// normalizes wall-clock timestamps (UNB S004 date:time and DTM+137) for golden comparisons.
func NormalizeAckEDIFACT(ackText string) (string, error) {
	ic, err := envelope.Parse([]byte(ackText))
	if err != nil {
		return "", err
	}
	issues := envelope.Validate(ic)
	for _, iss := range issues {
		if iss.Severity == "error" {
			return "", fmt.Errorf("ack failed envelope validation: %s: %s", iss.Code, iss.Message)
		}
	}
	var out strings.Builder
	if len(ic.UNARaw) == 9 {
		out.Write(ic.UNARaw)
	}
	d := ic.Delimiters
	for _, seg := range ic.Segments {
		switch seg.Tag {
		case "UNB":
			// Normalize S004 (elem 4) timestamp
			parts := make([]string, len(seg.Elements)+1)
			parts[0] = "UNB"
			for i, el := range seg.Elements {
				parts[i+1] = el.Raw
			}
			if len(seg.Elements) >= 4 {
				parts[4] = "<DATE><SEP><TIME>"
			}
			out.WriteString(strings.Join(parts, string(d.ElemSep)))
			out.WriteByte(d.SegTerm)
		case "DTM":
			if seg.CompVal(1, 0) == "137" {
				out.WriteString("DTM+137:<DTM>:203")
				out.WriteByte(d.SegTerm)
			} else {
				out.Write(seg.Raw)
			}
		default:
			out.Write(seg.Raw)
		}
	}
	return out.String(), nil
}

// CompareSubset checks that every key/value in expected is present and equal in actual.
func CompareSubset(expected, actual any, path string) string {
	switch exp := expected.(type) {
	case map[string]any:
		actMap, ok := actual.(map[string]any)
		if !ok {
			return fmt.Sprintf("%s: expected object, got %T", path, actual)
		}
		for k, ev := range exp {
			av, exists := actMap[k]
			if !exists {
				return fmt.Sprintf("%s.%s: missing key", path, k)
			}
			if diff := CompareSubset(ev, av, path+"."+k); diff != "" {
				return diff
			}
		}
		return ""
	case []any:
		actArr, ok := actual.([]any)
		if !ok {
			return fmt.Sprintf("%s: expected array, got %T", path, actual)
		}
		if len(actArr) < len(exp) {
			return fmt.Sprintf("%s: expected at least %d items, got %d", path, len(exp), len(actArr))
		}
		for i, ev := range exp {
			if diff := CompareSubset(ev, actArr[i], fmt.Sprintf("%s[%d]", path, i)); diff != "" {
				return diff
			}
		}
		return ""
	case json.Number:
		actNum, ok := actual.(json.Number)
		if !ok {
			return fmt.Sprintf("%s: expected number %s, got %T (%v)", path, exp, actual, actual)
		}
		r1, ok1 := new(big.Rat).SetString(exp.String())
		r2, ok2 := new(big.Rat).SetString(actNum.String())
		if !ok1 || !ok2 || r1.Cmp(r2) != 0 {
			return fmt.Sprintf("%s: number %s != %s", path, exp, actNum)
		}
		return ""
	default:
		if fmt.Sprintf("%v", expected) != fmt.Sprintf("%v", actual) {
			return fmt.Sprintf("%s: expected %v (%T), got %v (%T)", path, expected, expected, actual, actual)
		}
		return ""
	}
}
