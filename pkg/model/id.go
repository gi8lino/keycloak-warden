package model

import "uuid"

const (
	// uuidTextLength includes the four hyphens in a canonical UUID.
	uuidTextLength = 36
	// uuidV7Version is the high nibble of byte 6.
	uuidV7Version = 7
	// variantMask selects the two leading bits of byte 8.
	variantMask = 0xc0
	// rfcVariant identifies the RFC 9562 variant.
	rfcVariant = 0x80
)

// ValidID reports whether id is a canonical RFC 9562 UUIDv7 entity identifier.
func ValidID(id string) bool {
	if len(id) != uuidTextLength {
		return false
	}

	parsed, err := uuid.Parse(id)
	return err == nil &&
		parsed[6]>>4 == uuidV7Version &&
		parsed[8]&variantMask == rfcVariant &&
		parsed.String() == id
}
