package model

// ActiveBanPage contains a bounded snapshot of currently effective bans in IP order.
type ActiveBanPage struct {
	// Items contains the active decisions and their source and destination snapshots.
	Items []Record `json:"items" yaml:"items"`
	// NextAfterIP is the exclusive IP cursor for the next page; empty means the end.
	NextAfterIP string `json:"nextAfterIp,omitempty" yaml:"nextAfterIp,omitempty"`
}
