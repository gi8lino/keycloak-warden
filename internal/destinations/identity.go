package destinations

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint hashes resolved routing data without storing secret-bearing URLs.
func Fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
