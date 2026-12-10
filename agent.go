package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	mgmt "stest-relay/internal/control"
	"strconv"
	"strings"
	"time"
)

type agentCache struct {
	ID, Center string
	Revision   revision
	Upstream   *mgmt.Upstream       `json:"upstream,omitempty"`
	Access     *mgmt.AccessRevision `json:"access,omitempty"`
	Exits      *mgmt.ExitsRevision  `json:"exits,omitempty"`
}
type nodeAgent struct {
	id, endpoint, token, path string
	http                      *http.Client
	current                   revision
	upstream                  *mgmt.Upstream
	access                    *mgmt.AccessRevision
	exits                     *mgmt.ExitsRevision
	h                         heartbeat
	f                         *liveForwards
}

func (a *nodeAgent) applyExits(er *mgmt.ExitsRevision, persist bool) error {
	if er == nil || er.Version == "" {
		return errors.New("多出口配置不完整")
	}
	copied := &mgmt.ExitsRevision{
		Version: er.Version,
		Exits:   append([]mgmt.ExitRoute(nil), er.Exits...),
	}
	if a.f != nil {
		if err := a.f.setExits(copied.Exits); err != nil {
			return err
		}
	}
	if persist {
		if err := mgmt.SaveJSON(a.path, agentCache{a.id, a.endpoint, a.current, a.upstream, a.access, copied}); err != nil {
			return err
		}
	}
	a.exits = copied
	a.h.ExitsApplied = copied.Version
	a.h.ExitsError = ""
	return nil
}

func (a *nodeAgent) applyAccess(ar *mgmt.AccessRevision, persist bool) error {
	if ar == nil || ar.Version == "" {
		return errors.New("访问控制配置不完整")
	}
	matcher, err := ar.Policy.Compile()
	if err != nil {
		return err
	}
	copied := &mgmt.AccessRevision{Version: ar.Version, Policy: ar.Policy.Normalize()}
	if persist {
		if err := mgmt.SaveJSON(a.path, agentCache{a.id, a.endpoint, a.current, a.upstream, copied, a.exits}); err != nil {
			return err
		}
	}
	if a.f != nil {
		a.f.setAccess(matcher)
	}
	a.access = copied
	a.h.AccessApplied = copied.Version
	a.h.AccessError = ""
	return nil
}

func (a *nodeAgent) applyUpstream(u *mgmt.Upstream, persist bool) error {
	if u == nil || u.Version == "" || strings.TrimSpace(u.Host) == "" || strings.TrimSpace(u.Certificate) == "" {
		return errors.New("上游配置不完整")
	}
	host := strings.TrimSpace(u.Host)
	port := strings.TrimSpace(u.Port)
	if port == "" && a.f != nil && a.f.base != nil {
		port = a.f.base.cfg.port("server.port")
	}
	if port == "" {
		port = "8001"
	}
	n, pe := strconv.Atoi(port)
	if pe != nil || n < 1 || n > 65535 {
		return errors.New("上游端口无效")
	}
	tlsCfg, err := clientTLSFromPEM(host, []byte(u.Certificate))
	if err != nil {
		return err
	}
	copied := *u
	copied.Host = host
	copied.Port = port
	if persist {
		if err := mgmt.SaveJSON(a.path, agentCache{a.id, a.endpoint, a.current, &copied, a.access, a.exits}); err != nil {
			return err
		}
	}
	if a.f != nil {
		if err := a.f.setUpstream(host, port, copied.Token, tlsCfg); err != nil {
			return err
		}
	}
	a.upstream = &copied
	a.h.B = net.JoinHostPort(host, port)
	a.h.UpstreamApplied = copied.Version
	a.h.UpstreamError = ""
	return nil
}

func newAgent(cfg config, f *liveForwards, initial plan) (*nodeAgent, error) {
	endpoint := strings.TrimRight(cfg.v("center.url", ""), "/")
	u, e := url.Parse(endpoint)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("center.url 需要 HTTPS（本机回环地址可使用 HTTP）")
	}
	id, key := cfg.v("center.node-id", ""), cfg.v("center.node-token", "")
	if !mgmt.NodeID.MatchString(id) || key == "" {
		return nil, errors.New("需要有效的 center.node-id 和 center.node-token")
	}
	a := &nodeAgent{id: id, token: key, endpoint: endpoint, path: cfg.v("center.cache", "center-"+id+"-applied.json"), f: f, current: revision{Plan: initial},
		http: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		h:    heartbeat{B: net.JoinHostPort(cfg.v("server.host", "127.0.0.1"), cfg.port("server.port"))}}
	if f != nil && f.usage == nil {
		u, err := newUsageStore(usageCachePath(a.path))
		if err != nil {
			return nil, err
		}
		f.usage = u
	}
	b, e := os.ReadFile(a.path)
	if e == nil {
		var cache agentCache
		if e = json.Unmarshal(b, &cache); e != nil {
			return nil, e
		}
		if cache.ID != id || cache.Center != endpoint {
			return nil, errors.New("节点缓存不属于当前中心或节点，请为新节点指定独立 center.cache")
		}
		a.current = cache.Revision
		if cache.Upstream != nil {
			if ue := a.applyUpstream(cache.Upstream, false); ue != nil {
				return nil, ue
			}
		}
		if cache.Access != nil {
			if ae := a.applyAccess(cache.Access, false); ae != nil {
				return nil, ae
			}
		}
		if cache.Exits != nil {
			if ee := a.applyExits(cache.Exits, false); ee != nil {
				return nil, ee
			}
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	a.h.Applied = a.current.Version
	a.h.Tried = a.current.Version
	return a, nil
}
func (a *nodeAgent) poll(ctx context.Context) error {
	// At most three exchanges: heartbeat, first-time import, immediate receipt.
	for i := 0; i < 3; i++ {
		if a.f != nil {
			a.h.Exhausted = a.f.exhaustedPorts()
		}
		b, e := json.Marshal(a.h)
		if e != nil {
			return e
		}
		req, e := http.NewRequestWithContext(ctx, "POST", a.endpoint+"/agent/sync", bytes.NewReader(b))
		if e != nil {
			return e
		}
		req.Header.Set("Authorization", "Bearer "+a.token)
		req.Header.Set("X-Node-ID", a.id)
		req.Header.Set("X-Port-Policy", "5")
		req.Header.Set("X-Node-Version", appVersion)
		req.Header.Set("Content-Type", "application/json")
		res, e := a.http.Do(req)
		if e != nil {
			return e
		}
		body, e := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		res.Body.Close()
		if e != nil {
			return e
		}
		if res.StatusCode != 200 {
			if res.StatusCode == http.StatusUnauthorized && a.current.Version != "revoked" {
				restricted := a.current
				restricted.Version = "revoked"
				restricted.Plan.Rules = nil
				a.f.revoke()
				if err := mgmt.SaveJSON(a.path, agentCache{a.id, a.endpoint, restricted, nil, nil, nil}); err != nil {
					return err
				}
				a.current = restricted
				a.upstream = nil
				a.access = nil
				a.exits = nil
				a.h.Applied = restricted.Version
			}
			return fmt.Errorf("中心 HTTP %d: %.200s", res.StatusCode, body)
		}
		var reply struct {
			Bootstrap bool
			Desired   *revision
			Upstream  *mgmt.Upstream       `json:"upstream"`
			Access    *mgmt.AccessRevision `json:"access"`
			Exits     *mgmt.ExitsRevision  `json:"exits"`
			Month     string               `json:"month"`
			Usage     map[int]int64        `json:"usage"`
		}
		if e = json.Unmarshal(body, &reply); e != nil {
			return e
		}
		if a.f != nil && (reply.Month != "" || len(reply.Usage) > 0) {
			a.f.syncUsage(reply.Month, reply.Usage)
		}
		sideChanged := false
		if reply.Upstream != nil && reply.Upstream.Version != a.h.UpstreamApplied {
			if !(i > 0 && a.h.UpstreamError != "") {
				if ue := a.applyUpstream(reply.Upstream, true); ue != nil {
					a.h.UpstreamError = ue.Error()
					log.Printf("center upstream apply: %v", ue)
				} else {
					sideChanged = true
				}
			}
		}
		if reply.Access != nil && reply.Access.Version != a.h.AccessApplied {
			if !(i > 0 && a.h.AccessError != "") {
				if ae := a.applyAccess(reply.Access, true); ae != nil {
					a.h.AccessError = ae.Error()
					log.Printf("center access apply: %v", ae)
				} else {
					sideChanged = true
				}
			}
		}
		if reply.Exits != nil && reply.Exits.Version != a.h.ExitsApplied {
			if !(i > 0 && a.h.ExitsError != "") {
				if ee := a.applyExits(reply.Exits, true); ee != nil {
					a.h.ExitsError = ee.Error()
					log.Printf("center exits apply: %v", ee)
				} else {
					sideChanged = true
				}
			}
		}
		a.h.Initial = nil
		if reply.Bootstrap {
			a.h.Initial = &a.current.Plan
			continue
		}
		v := reply.Desired
		if v == nil {
			if sideChanged {
				continue
			}
			if a.f != nil && a.f.usage != nil {
				_ = a.f.usage.save()
			}
			return nil
		}
		if i > 0 && a.h.Tried == v.Version && a.h.Error != "" && !sideChanged {
			return nil
		}
		a.h.Tried = v.Version
		e = a.f.apply(v.Plan, func() error { return mgmt.SaveJSON(a.path, agentCache{a.id, a.endpoint, *v, a.upstream, a.access, a.exits}) })
		if e != nil {
			a.h.Error = e.Error()
			log.Printf("center apply: %v", e)
		} else {
			a.current = *v
			a.h.Applied = v.Version
			a.h.Error = ""
		}
	}
	return nil
}
func (a *nodeAgent) run(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	defer a.http.CloseIdleConnections()
	for {
		if e := a.poll(ctx); e != nil && ctx.Err() == nil {
			log.Printf("center sync: %v", e)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
