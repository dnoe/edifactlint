package envelope

import "bytes"

// Format pretty-prints an EDIFACT interchange (one segment per line) or collapses it to a single-line stream.
func Format(raw []byte, singleLine bool) ([]byte, error) {
	ics, err := ParseAll(raw)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Grow(len(raw) + len(ics)*32)

	for ii, ic := range ics {
		if ii > 0 && !singleLine {
			out.WriteByte('\n')
		}
		if len(ic.UNARaw) == 9 {
			out.Write(ic.UNARaw)
			if !singleLine {
				out.WriteByte('\n')
			}
		}
		for _, seg := range ic.Segments {
			if singleLine && (bytes.IndexByte(seg.Raw, '\r') >= 0 || bytes.IndexByte(seg.Raw, '\n') >= 0) {
				for _, b := range seg.Raw {
					if b != '\r' && b != '\n' {
						out.WriteByte(b)
					}
				}
			} else {
				out.Write(seg.Raw)
			}
			if !singleLine {
				out.WriteByte('\n')
			}
		}
	}
	return out.Bytes(), nil
}
