package model

// EventKind identifies the category of a security event.
type EventKind string

const (
	// EventUser identifies user events.
	EventUser EventKind = "user"
	// EventAdmin identifies administrative events.
	EventAdmin EventKind = "admin"
)

// Valid reports whether the kind identifies a supported event category.
func (k EventKind) Valid() bool {
	switch k {
	case EventUser, EventAdmin:
		return true
	default:
		return false
	}
}
