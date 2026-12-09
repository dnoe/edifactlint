package envelope

import (
	"errors"
	"strings"
)

// ComputeGS1Mod10 computes the GS1 Modulo-10 check digit for a numeric body (all digits except the check digit).
func ComputeGS1Mod10(body string) (byte, error) {
	if len(body) == 0 {
		return 0, errors.New("empty GS1 body")
	}
	sum := 0
	// From right to left, positions 1, 3, 5... (odd from right) have weight 3; even have weight 1.
	weight := 3
	for i := len(body) - 1; i >= 0; i-- {
		c := body[i]
		if c < '0' || c > '9' {
			return 0, errors.New("GS1 identifier must contain only ASCII digits")
		}
		sum += int(c-'0') * weight
		if weight == 3 {
			weight = 1
		} else {
			weight = 3
		}
	}
	cd := (10 - (sum % 10)) % 10
	return byte('0' + cd), nil
}

// ValidateGS1Mod10 verifies a numeric GS1 identifier (body + trailing check digit).
func ValidateGS1Mod10(digits string) bool {
	if len(digits) < 2 {
		return false
	}
	cd, err := ComputeGS1Mod10(digits[:len(digits)-1])
	if err != nil {
		return false
	}
	return digits[len(digits)-1] == cd
}

// ValidateGTIN checks a GTIN-8, GTIN-12, GTIN-13, or GTIN-14 check digit.
func ValidateGTIN(s string) bool {
	s = strings.TrimSpace(s)
	switch len(s) {
	case 8, 12, 13, 14:
		return ValidateGS1Mod10(s)
	default:
		return false
	}
}

// ValidateGLN checks a 13-digit GS1 Global Location Number.
func ValidateGLN(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) == 13 && ValidateGS1Mod10(s)
}

// ValidateSSCC18 validates an 18-digit GS1 SSCC-18 (or 20-digit with leading "00" AI).
// Returns the normalized 18-digit SSCC and whether it is valid.
func ValidateSSCC18(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) == 20 && strings.HasPrefix(s, "00") {
		s = s[2:]
	}
	if len(s) != 18 {
		return s, false
	}
	return s, ValidateGS1Mod10(s)
}

// ISO6346Info holds parsed components and check-digit status of an ISO 6346 container ID.
type ISO6346Info struct {
	Raw                string `json:"raw"`
	OwnerCode          string `json:"owner_code"`
	Category           byte   `json:"category"`
	Serial             string `json:"serial"`
	CheckDigit         byte   `json:"check_digit"`
	ExpectedCheckDigit byte   `json:"expected_check_digit"`
	Valid              bool   `json:"valid"`
}

func iso6346LetterVal(c byte) (int, bool) {
	if c < 'A' || c > 'Z' {
		return 0, false
	}
	// A=10, B=12, C=13 ... skipping multiples of 11 (11, 22, 33)
	// Offset 0..25 maps to 10..38 skipping 11, 22, 33:
	// A(0)=10
	// B(1)..K(10) -> 12..21 (offset + 11)
	// L(11)..U(20) -> 23..32 (offset + 12)
	// V(21)..Z(25) -> 34..38 (offset + 13)
	off := int(c - 'A')
	switch {
	case off == 0:
		return 10, true
	case off <= 10:
		return off + 11, true
	case off <= 20:
		return off + 12, true
	default:
		return off + 13, true
	}
}

// ComputeISO6346CheckDigit computes the ISO 6346 check digit for a 10-char prefix (4 letters + 6 digits).
func ComputeISO6346CheckDigit(prefix10 string) (byte, error) {
	s := strings.ToUpper(strings.TrimSpace(prefix10))
	if len(s) != 10 {
		return 0, errors.New("ISO 6346 prefix must be 10 characters (4 letters + 6 digits)")
	}
	sum := 0
	weight := 1
	for i := 0; i < 4; i++ {
		v, ok := iso6346LetterVal(s[i])
		if !ok {
			return 0, errors.New("ISO 6346 owner+category prefix must be 4 uppercase letters A-Z")
		}
		sum += v * weight
		weight <<= 1
	}
	for i := 4; i < 10; i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, errors.New("ISO 6346 serial must be 6 ASCII digits")
		}
		sum += int(c-'0') * weight
		weight <<= 1
	}
	cd := (sum % 11) % 10
	return byte('0' + cd), nil
}

// ValidateISO6346 parses and validates an 11-character contiguous ISO 6346 container number.
func ValidateISO6346(code string) (ISO6346Info, error) {
	clean := strings.ToUpper(strings.TrimSpace(code))
	if len(clean) != 11 {
		return ISO6346Info{Raw: code}, errors.New("ISO 6346 container number must be 11 contiguous characters (4 letters + 6 digits + 1 check digit)")
	}
	cat := clean[3]
	if cat != 'U' && cat != 'J' && cat != 'Z' && cat != 'R' {
		return ISO6346Info{Raw: code}, errors.New("ISO 6346 category identifier (4th letter) must be U, J, Z, or R")
	}
	expected, err := ComputeISO6346CheckDigit(clean[:10])
	if err != nil {
		return ISO6346Info{Raw: code}, err
	}
	actual := clean[10]
	if actual < '0' || actual > '9' {
		return ISO6346Info{Raw: code}, errors.New("ISO 6346 check digit must be 0-9")
	}
	return ISO6346Info{
		Raw:                clean,
		OwnerCode:          clean[:3],
		Category:           cat,
		Serial:             clean[4:10],
		CheckDigit:         actual,
		ExpectedCheckDigit: expected,
		Valid:              actual == expected,
	}, nil
}

// ISO6346SizeTypeDesc returns a human description of common ISO 6346 container size/type codes.
func ISO6346SizeTypeDesc(code string) (string, bool) {
	desc, ok := iso6346SizeTypes[strings.ToUpper(strings.TrimSpace(code))]
	return desc, ok
}

var iso6346SizeTypes = map[string]string{
	"20G0": "20ft x 8ft General Purpose Dry Container",
	"22G0": "20ft x 8ft6in General Purpose Dry Container",
	"22G1": "20ft x 8ft6in General Purpose Dry Container (Passive Vents)",
	"22R1": "20ft x 8ft6in Thermal / Reefer Container (Mechanically Refrigerated)",
	"22U1": "20ft x 8ft6in Open Top Container",
	"22T1": "20ft x 8ft6in Tank Container (Non-Dangerous Liquids)",
	"22T5": "20ft x 8ft6in Tank Container (Dangerous Liquids)",
	"22P1": "20ft x 8ft6in Flat Rack (Fixed Ends)",
	"25G1": "20ft x 9ft6in High Cube General Purpose Dry Container",
	"42G0": "40ft x 8ft6in General Purpose Dry Container",
	"42G1": "40ft x 8ft6in General Purpose Dry Container (Passive Vents)",
	"42R1": "40ft x 8ft6in Thermal / Reefer Container",
	"42U1": "40ft x 8ft6in Open Top Container",
	"42P1": "40ft x 8ft6in Flat Rack (Fixed Ends)",
	"45G0": "40ft x 9ft6in High Cube Dry Container",
	"45G1": "40ft x 9ft6in High Cube General Purpose Dry Container",
	"45R1": "40ft x 9ft6in High Cube Thermal / Reefer Container",
	"45U1": "40ft x 9ft6in High Cube Open Top Container",
	"45P3": "40ft x 9ft6in High Cube Collapsible Flat Rack",
	"L5G1": "45ft x 9ft6in High Cube General Purpose Dry Container",
	"L5R1": "45ft x 9ft6in High Cube Thermal / Reefer Container",
}
