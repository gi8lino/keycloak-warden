package retry

import "strings"

// maxActorBytes bounds the audit identity.
const maxActorBytes = 512

// ParseActor trims the operator identity and checks that it fits in a single audit entry.
func ParseActor(raw string) (string, bool) {
	actor := strings.TrimSpace(raw)
	return actor, actor != "" && len(actor) <= maxActorBytes && !strings.ContainsAny(actor, "\x00\r\n\t")
}
