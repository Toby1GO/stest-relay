package control

import (
	"fmt"
	"time"
)

var billingZone = time.FixedZone("UTC+8", 8*3600)

func Month(t time.Time) string { return t.In(billingZone).Format("2006-01") }

func PreviousMonth(t time.Time) string {
	loc := t.In(billingZone)
	first := time.Date(loc.Year(), loc.Month(), 1, 0, 0, 0, 0, billingZone)
	return first.AddDate(0, -1, 0).Format("2006-01")
}

func NextMonthStart(t time.Time) time.Time {
	loc := t.In(billingZone)
	return time.Date(loc.Year(), loc.Month()+1, 1, 0, 0, 0, 0, billingZone)
}

type Bytes struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

func UsageKey(owner string, port int, t time.Time) string {
	return fmt.Sprintf("%s/%s/%d", Month(t), owner, port)
}

type ExitReport struct {
	Port  int              `json:"port"`
	Usage map[string]Bytes `json:"usage"`
}

type ExitClient struct {
	Token string `json:"token"`
	Owner string `json:"owner"`
}

type ExitSyncResponse struct {
	Version       string       `json:"version,omitempty"`
	Clients       []ExitClient `json:"clients,omitempty"`
	RevokedStatic []string     `json:"revokedStatic,omitempty"`
}
