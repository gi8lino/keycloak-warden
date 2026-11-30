package model

import "uuid"

// ValidID reports whether id is a canonical RFC 9562 UUIDv7 entity identifier.
func ValidID(id string) bool {
	if len(id) != 36 {
		return false
	}

	parsed, err := uuid.Parse(id)
	return err == nil && parsed[6]>>4 == 7 && parsed[8]&0xc0 == 0x80 && parsed.String() == id
}
