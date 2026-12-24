package envelope

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// ParseDecimalInt64 parses an integer or decimal string into a scaled int64 (val * 10^scale)
// using strictly integer arithmetic, honoring decMark ('.', ',', or 0 to accept either '.' or ',').
func ParseDecimalInt64(raw string, decMark byte, scale int) (int64, error) {
	if scale < 0 || scale > 9 {
		return 0, fmt.Errorf("invalid decimal scale %d", scale)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty numeric value")
	}

	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return 0, errors.New("missing digits")
	}

	var intPart, fracPart string
	if decMark == 0 {
		dotIdx := strings.IndexByte(s, '.')
		commaIdx := strings.IndexByte(s, ',')
		if dotIdx >= 0 && commaIdx >= 0 {
			return 0, fmt.Errorf("mixed decimal marks in %q", raw)
		}
		active := byte('.')
		idx := dotIdx
		if commaIdx >= 0 {
			active = ','
			idx = commaIdx
		}
		if idx < 0 {
			intPart = s
		} else {
			intPart = s[:idx]
			fracPart = s[idx+1:]
			if strings.IndexByte(fracPart, active) >= 0 {
				return 0, fmt.Errorf("multiple decimal marks in %q", raw)
			}
		}
	} else {
		if decMark != '.' && decMark != ',' {
			decMark = '.'
		}
		dotIdx := strings.IndexByte(s, decMark)
		if dotIdx < 0 {
			// Also reject unexpected alternate decimal separator
			other := byte(',')
			if decMark == ',' {
				other = '.'
			}
			if strings.IndexByte(s, other) >= 0 {
				return 0, fmt.Errorf("unexpected decimal mark %q (expected %q) in %q", other, decMark, raw)
			}
			intPart = s
		} else {
			intPart = s[:dotIdx]
			fracPart = s[dotIdx+1:]
			if strings.IndexByte(fracPart, decMark) >= 0 {
				return 0, fmt.Errorf("multiple decimal marks in %q", raw)
			}
		}
	}

	if intPart == "" && fracPart == "" {
		return 0, fmt.Errorf("invalid decimal %q", raw)
	}

	var acc int64
	for i := 0; i < len(intPart); i++ {
		c := intPart[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid digit %q in %q", c, raw)
		}
		d := int64(c - '0')
		if acc > (math.MaxInt64-d)/10 {
			return 0, fmt.Errorf("integer overflow parsing %q", raw)
		}
		acc = acc*10 + d
	}

	for i := 0; i < scale; i++ {
		var d int64
		if i < len(fracPart) {
			c := fracPart[i]
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("invalid fractional digit %q in %q", c, raw)
			}
			d = int64(c - '0')
		}
		if acc > (math.MaxInt64-d)/10 {
			return 0, fmt.Errorf("scale overflow parsing %q", raw)
		}
		acc = acc*10 + d
	}

	// Validate remaining fractional digits and round half-up on first excess digit if present.
	for i := scale; i < len(fracPart); i++ {
		c := fracPart[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid fractional digit %q in %q", c, raw)
		}
	}
	if len(fracPart) > scale && fracPart[scale] >= '5' {
		if acc == math.MaxInt64 {
			return 0, fmt.Errorf("rounding overflow parsing %q", raw)
		}
		acc++
	}

	if neg {
		return -acc, nil
	}
	return acc, nil
}

// FormatDecimalInt64 formats a scaled int64 value using decMark ('.' or ',').
func FormatDecimalInt64(val int64, decMark byte, scale int) string {
	if decMark != '.' && decMark != ',' {
		decMark = '.'
	}
	if scale <= 0 {
		return fmt.Sprintf("%d", val)
	}

	neg := val < 0
	var mag uint64
	if neg {
		mag = uint64(-(val + 1)) + 1
	} else {
		mag = uint64(val)
	}

	if scale > 18 {
		digits := fmt.Sprintf("%d", mag)
		var b strings.Builder
		if neg {
			b.WriteByte('-')
		}
		if len(digits) <= scale {
			b.WriteByte('0')
			b.WriteByte(decMark)
			for i := 0; i < scale-len(digits); i++ {
				b.WriteByte('0')
			}
			b.WriteString(digits)
		} else {
			split := len(digits) - scale
			b.WriteString(digits[:split])
			b.WriteByte(decMark)
			b.WriteString(digits[split:])
		}
		return b.String()
	}

	pow := uint64(1)
	for i := 0; i < scale; i++ {
		pow *= 10
	}
	whole := mag / pow
	frac := mag % pow

	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	b.WriteString(fmt.Sprintf("%d", whole))
	b.WriteByte(decMark)
	fracStr := fmt.Sprintf("%0*d", scale, frac)
	b.WriteString(fracStr)
	return b.String()
}

// FormatDecimalTrimmed formats a scaled int64 without trailing fractional zeros (and without decMark if integer).
func FormatDecimalTrimmed(val int64, decMark byte, scale int) string {
	s := FormatDecimalInt64(val, decMark, scale)
	if scale <= 0 {
		return s
	}
	if decMark != '.' && decMark != ',' {
		decMark = '.'
	}
	idx := strings.IndexByte(s, decMark)
	if idx < 0 {
		return s
	}
	s = strings.TrimRight(s, "0")
	if len(s) > 0 && s[len(s)-1] == decMark {
		s = s[:len(s)-1]
	}
	return s
}
