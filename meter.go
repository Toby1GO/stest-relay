package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	mgmt "stest-relay/internal/control"
	"strconv"
	"strings"
	"sync"
	"time"
)

type exitClientsCache struct {
	ID            string            `json:"id"`
	Center        string            `json:"center"`
	Version       string            `json:"version"`
	Clients       []mgmt.ExitClient `json:"clients,omitempty"`
	RevokedStatic []string          `json:"revokedStatic,omitempty"`
	Revoked       bool              `json:"revoked,omitempty"`
}

type exitMeter struct {
	mu             sync.Mutex
	staticTokens   []string
	owners         map[string]string
	dynamicClients []mgmt.ExitClient
	revokedStatic  map[string]bool
	syncVersion    string
	revoked        bool
	clientsPath    string
	nodeID         string
	centerURL      string
	onRevoke       func()
	usage          map[string]mgmt.Bytes
	path           string
	dirty          bool
}

func loadMeter(c config) (*exitMeter, error) {
	m := &exitMeter{
		staticTokens:  c.tokens(),
		owners:        map[string]string{},
		revokedStatic: map[string]bool{},
		usage:         map[string]mgmt.Bytes{},
		path:          c.v("server.meter.path", "meter-monthly.json"),
	}
	for k, token := range c {
		owner, ok := strings.CutPrefix(k, "server.meter.owner.")
		if !ok {
			continue
		}
		if !mgmt.NodeID.MatchString(owner) || m.owners[token] != "" {
			return nil, errors.New("invalid or duplicate metering identity")
		}
		allowed := false
		for _, t := range m.staticTokens {
			if t == token {
				allowed = true
			}
		}
		if !allowed {
			return nil, fmt.Errorf("meter owner %s requires an allowed token", owner)
		}
		m.owners[token] = owner
	}
	b, e := os.ReadFile(m.path)
	if e == nil {
		e = json.Unmarshal(b, &m.usage)
		if m.usage == nil {
			return nil, errors.New("empty meter database")
		}
	} else if os.IsNotExist(e) {
		e = nil
	}
	if e != nil {
		return nil, e
	}
	endpoint := strings.TrimRight(c.v("center.url", ""), "/")
	nodeID := c.v("center.node-id", "")
	if endpoint != "" && mgmt.NodeID.MatchString(nodeID) {
		m.centerURL = endpoint
		m.nodeID = nodeID
		m.clientsPath = c.v("server.clients.cache", "center-"+nodeID+"-clients.json")
		cb, ce := os.ReadFile(m.clientsPath)
		if ce == nil {
			var cache exitClientsCache
			if ce = json.Unmarshal(cb, &cache); ce != nil {
				return nil, ce
			}
			if cache.ID != nodeID || cache.Center != endpoint {
				return nil, errors.New("出口客户端缓存不属于当前中心或节点")
			}
			m.syncVersion = cache.Version
			m.dynamicClients = cache.Clients
			m.revoked = cache.Revoked
			for _, owner := range cache.RevokedStatic {
				m.revokedStatic[owner] = true
			}
		} else if !os.IsNotExist(ce) {
			return nil, ce
		}
	}
	return m, nil
}
func (m *exitMeter) authenticate(token string, fallbackTokens []string) (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revoked {
		return false, ""
	}
	matched := 0
	var matchedOwner string
	for _, cl := range m.dynamicClients {
		if subtle.ConstantTimeCompare([]byte(cl.Token), []byte(token)) == 1 {
			matched = 1
			matchedOwner = cl.Owner
		}
	}
	if matched == 1 {
		return true, matchedOwner
	}
	staticList := m.staticTokens
	if len(staticList) == 0 {
		staticList = fallbackTokens
	}
	for _, s := range staticList {
		if subtle.ConstantTimeCompare([]byte(s), []byte(token)) == 1 {
			owner := m.owners[s]
			if owner != "" && m.revokedStatic[owner] {
				continue
			}
			matched = 1
			matchedOwner = owner
		}
	}
	return matched == 1, matchedOwner
}
func (m *exitMeter) applySync(resp mgmt.ExitSyncResponse) error {
	if resp.Version == "" {
		return nil
	}
	m.mu.Lock()
	if !m.revoked && resp.Version == m.syncVersion {
		m.mu.Unlock()
		return nil
	}
	validClients := make([]mgmt.ExitClient, 0, len(resp.Clients))
	for _, cl := range resp.Clients {
		if cl.Token == "" || !mgmt.NodeID.MatchString(cl.Owner) {
			continue
		}
		validClients = append(validClients, cl)
	}
	revokedSet := map[string]bool{}
	revokedList := make([]string, 0, len(resp.RevokedStatic))
	for _, owner := range resp.RevokedStatic {
		if mgmt.NodeID.MatchString(owner) && !revokedSet[owner] {
			revokedSet[owner] = true
			revokedList = append(revokedList, owner)
		}
	}
	m.dynamicClients = validClients
	m.revokedStatic = revokedSet
	m.syncVersion = resp.Version
	m.revoked = false
	path := m.clientsPath
	cache := exitClientsCache{
		ID:            m.nodeID,
		Center:        m.centerURL,
		Version:       resp.Version,
		Clients:       validClients,
		RevokedStatic: revokedList,
	}
	m.mu.Unlock()
	if path != "" {
		return mgmt.SaveJSON(path, cache)
	}
	return nil
}
func (m *exitMeter) revoke() error {
	m.mu.Lock()
	wasRevoked := m.revoked
	m.revoked = true
	m.dynamicClients = nil
	m.syncVersion = "revoked"
	path := m.clientsPath
	cb := m.onRevoke
	cache := exitClientsCache{
		ID:      m.nodeID,
		Center:  m.centerURL,
		Version: "revoked",
		Revoked: true,
	}
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
	if !wasRevoked && path != "" {
		return mgmt.SaveJSON(path, cache)
	}
	return nil
}
func (m *exitMeter) add(owner string, port int, in bool, n int) {
	key := mgmt.UsageKey(owner, port, time.Now())
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.usage[key]
	if in {
		b.Up += int64(n)
	} else {
		b.Down += int64(n)
	}
	m.usage[key] = b
	m.dirty = true
}
func (m *exitMeter) snapshot() (map[string]mgmt.Bytes, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirty {
		if e := mgmt.SaveJSON(m.path, m.usage); e != nil {
			return nil, e
		}
		m.dirty = false
	}
	return maps.Clone(m.usage), nil
}
func (m *exitMeter) report(ctx context.Context, c config, httpClient *http.Client) error {
	usage, e := m.snapshot()
	if e != nil {
		return e
	}
	endpoint := strings.TrimRight(c.v("center.url", ""), "/")
	if endpoint == "" {
		return nil
	}
	u, e := url.Parse(endpoint)
	if e != nil || u.User != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return errors.New("invalid center endpoint")
	}
	now := time.Now()
	curPrefix := mgmt.Month(now) + "/"
	prevPrefix := mgmt.PreviousMonth(now) + "/"
	recent := make(map[string]mgmt.Bytes, len(usage))
	for k, v := range usage {
		if strings.HasPrefix(k, curPrefix) || strings.HasPrefix(k, prevPrefix) {
			recent[k] = v
		}
	}
	port, _ := strconv.Atoi(c.port("server.port"))
	data, e := json.Marshal(mgmt.ExitReport{Port: port, Usage: recent})
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", endpoint+"/agent/exit", bytes.NewReader(data))
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+c.v("center.node-token", ""))
	req.Header.Set("X-Node-ID", c.v("center.node-id", ""))
	req.Header.Set("X-Exit-Sync", "1")
	req.Header.Set("X-Node-Version", appVersion)
	req.Header.Set("Content-Type", "application/json")
	res, e := httpClient.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	body, e := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if e != nil {
		return e
	}
	if res.StatusCode == http.StatusUnauthorized {
		if re := m.revoke(); re != nil {
			log.Printf("meter revoke save: %v", re)
		}
		return fmt.Errorf("exit report HTTP %d", res.StatusCode)
	}
	if res.StatusCode != 200 {
		return fmt.Errorf("exit report HTTP %d", res.StatusCode)
	}
	if len(bytes.TrimSpace(body)) > 0 {
		var syncResp mgmt.ExitSyncResponse
		if je := json.Unmarshal(body, &syncResp); je == nil && syncResp.Version != "" {
			if ae := m.applySync(syncResp); ae != nil {
				log.Printf("meter sync apply: %v", ae)
			}
		}
	}
	return nil
}
func (m *exitMeter) run(ctx context.Context, c config) {
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		if e := m.report(ctx, c, client); e != nil && ctx.Err() == nil {
			log.Printf("meter: %v", e)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
