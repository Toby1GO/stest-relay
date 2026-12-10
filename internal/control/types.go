package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	MaxQuotaBytes int64 = 1 << 50         // 1 PiB per mapping per month
	MaxRateBps    int64 = 125_000_000_000 // 1,000,000 Mbps
)

type Mapping struct {
	Customer   string     `json:"customer,omitempty"`
	Remark     string     `json:"remark,omitempty"`
	Port       int        `json:"port"`
	Target     string     `json:"target"`
	Exit       string     `json:"exit,omitempty"`
	UDP        bool       `json:"udp"`
	Disabled   bool       `json:"disabled,omitempty"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	QuotaBytes int64      `json:"quotaBytes,omitempty"`
	RateBps    int64      `json:"rateBps,omitempty"`
}

func (m Mapping) Restricted(now time.Time) bool {
	return m.Disabled || (m.ExpiresAt != nil && !now.Before(*m.ExpiresAt))
}

func (m Mapping) QuotaExceeded(used int64) bool {
	return m.QuotaBytes > 0 && used >= m.QuotaBytes
}

type Plan struct {
	Rules []Mapping `json:"rules"`
	IP    string    `json:"ip"`
	Ports string    `json:"ports"`
}

type Upstream struct {
	Version     string `json:"version"`
	Host        string `json:"host"`
	Port        string `json:"port,omitempty"`
	Token       string `json:"token,omitempty"`
	Certificate string `json:"certificate"`
}

type ExitRoute struct {
	ID          string `json:"id"`
	Host        string `json:"host"`
	Port        string `json:"port,omitempty"`
	Token       string `json:"token"`
	Certificate string `json:"certificate"`
}

type ExitsRevision struct {
	Version string      `json:"version"`
	Exits   []ExitRoute `json:"exits,omitempty"`
}

type Revision struct {
	Version string `json:"version"`
	Plan    Plan   `json:"plan"`
}
type Heartbeat struct {
	Applied         string `json:"applied"`
	Tried           string `json:"tried"`
	Error           string `json:"error"`
	B               string `json:"b"`
	UpstreamApplied string `json:"upstreamApplied,omitempty"`
	UpstreamError   string `json:"upstreamError,omitempty"`
	AccessApplied   string `json:"accessApplied,omitempty"`
	AccessError     string `json:"accessError,omitempty"`
	ExitsApplied    string `json:"exitsApplied,omitempty"`
	ExitsError      string `json:"exitsError,omitempty"`
	Initial         *Plan  `json:"initial,omitempty"`
	Exhausted       []int  `json:"exhausted,omitempty"`
}

var NodeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func SaveJSON(path string, v any) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".stest-state-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(v)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
