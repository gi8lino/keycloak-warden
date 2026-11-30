package model

import "uuid"

// ValidID reports whether id is a canonical RFC 9562 UUIDv7 entity identifier.
func ValidID(id string) bool {
	// Require the canonical 36-character UUID representation.
	if len(id) != 36 {
		return false
	}

	parsed, err := uuid.Parse(id)
	return err == nil && // Require a syntactically valid UUID.
		parsed[6]>>4 == 7 && // Require UUID version 7.
		parsed[8]&0xc0 == 0x80 && // Require the RFC 9562 variant (binary 10).
		parsed.String() == id // Require canonical lowercase formatting.
}
