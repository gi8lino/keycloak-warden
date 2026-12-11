package retry

import "strings"

// ParseActor trims the operator identity and checks that it fits in a single audit entry.
func ParseActor(raw string) (string, bool) {
	actor := strings.TrimSpace(raw)
	return actor, actor != "" && len(actor) <= 512 && !strings.ContainsAny(actor, "\x00\r\n\t")
}
