package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"sort"
	mgmt "stest-relay/internal/control"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Only these fields may be changed remotely. Credentials and B stay local.
type mapping = mgmt.Mapping
type plan = mgmt.Plan
type revision = mgmt.Revision
type heartbeat = mgmt.Heartbeat

func fromProperties(c config) (plan, error) {
	ms, e := forwardMappings(c)
	p := plan{Rules: []mapping{}, IP: c.v("client.udp.advertise-ip", ""), Ports: c.v("client.udp.ports", "20000-20127")}
	for _, m := range ms {
		n, _ := strconv.Atoi(m.port)
		p.Rules = append(p.Rules, mapping{Port: n, Target: m.addr, UDP: c.yes("client.forward-udp."+m.port, false)})
	}
	return p, e
}
func planConfig(p plan, base config) (config, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	c := maps.Clone(base)
	if c == nil {
		c = config{}
	}
	for k := range c {
		if strings.HasPrefix(k, "client.forward.") || strings.HasPrefix(k, "client.forward-udp.") {
			delete(c, k)
		}
	}
	c["client.udp.ports"] = p.Ports
	c["client.udp.advertise-ip"] = p.IP
	for _, m := range p.Rules {
		k := strconv.Itoa(m.Port)
		c["client.forward."+k] = m.Target
		c["client.forward-udp."+k] = strconv.FormatBool(m.UDP)
	}
	return c, nil
}

type binding struct {
	net.Listener
	handle   func(net.Conn)
	expiry   *time.Timer
	deadline *time.Time
	stop     chan struct{}
	stopOnce sync.Once
	guard    *portGuard
}
type exitTarget struct {
	host, port, token string
	tls               *tls.Config
}

type liveForwards struct {
	mu         sync.Mutex
	active     map[int]*binding
	sessions   map[int]map[net.Conn]bool
	acceptors  sync.WaitGroup
	g          *group
	base       *client
	exits      map[string]exitTarget
	access     atomic.Pointer[mgmt.AccessMatcher]
	onError    func(error)
	usage      *usageStore
	lastPlan   *plan
	monthTimer *time.Timer
	closed     bool
}

func (f *liveForwards) setAccess(m *mgmt.AccessMatcher) {
	f.access.Store(m)
}

func (f *liveForwards) clientForExitLocked(planCfg config, exitID string) (*client, error) {
	if exitID == "" {
		return &client{cfg: planCfg, tls: f.base.tls, access: &f.access}, nil
	}
	ex, ok := f.exits[exitID]
	if !ok {
		return nil, fmt.Errorf("出口 %s 尚未同步就绪", exitID)
	}
	cfg := maps.Clone(planCfg)
	cfg["server.host"] = ex.host
	cfg["server.port"] = ex.port
	cfg["client.auth.token"] = ex.token
	return &client{cfg: cfg, tls: ex.tls, access: &f.access}, nil
}

func (f *liveForwards) rebindHandlersLocked() error {
	if f.lastPlan == nil || f.closed {
		return nil
	}
	planCfg, e := planConfig(*f.lastPlan, f.base.cfg)
	if e != nil {
		return e
	}
	for _, r := range f.lastPlan.Rules {
		b := f.active[r.Port]
		if b == nil {
			continue
		}
		next, err := f.clientForExitLocked(planCfg, r.Exit)
		if err != nil {
			continue
		}
		guard := b.guard
		m := fixedTarget{strconv.Itoa(r.Port), strings.TrimSpace(r.Target)}
		b.handle = func(c net.Conn) { next.forward(c, m, guard) }
	}
	return nil
}

func (f *liveForwards) setExits(routes []mgmt.ExitRoute) error {
	nextMap := make(map[string]exitTarget, len(routes))
	for _, rt := range routes {
		id := strings.TrimSpace(rt.ID)
		host := strings.TrimSpace(rt.Host)
		port := strings.TrimSpace(rt.Port)
		if port == "" {
			port = "8001"
		}
		if !mgmt.NodeID.MatchString(id) || host == "" || rt.Token == "" || strings.TrimSpace(rt.Certificate) == "" {
			return fmt.Errorf("附加出口 %q 配置不完整", id)
		}
		n, pe := strconv.Atoi(port)
		if pe != nil || n < 1 || n > 65535 {
			return fmt.Errorf("附加出口 %q 端口无效", id)
		}
		tlsCfg, err := clientTLSFromPEM(host, []byte(rt.Certificate))
		if err != nil {
			return fmt.Errorf("附加出口 %q 证书无效: %w", id, err)
		}
		nextMap[id] = exitTarget{host: host, port: port, token: rt.Token, tls: tlsCfg}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exits = nextMap
	return f.rebindHandlersLocked()
}

func (f *liveForwards) ensureUsageLocked() *usageStore {
	if f.usage == nil {
		f.usage, _ = newUsageStore("")
	}
	return f.usage
}

// apply is serialized with Close by the caller. Reserve every new port and
// persist the candidate before publishing anything. Sessions own their handler.
func (f *liveForwards) apply(p plan, persist func() error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = false
	return f.applyLocked(p, persist)
}

func (f *liveForwards) setUpstream(host, port, token string, tlsCfg *tls.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.base == nil {
		return errors.New("missing base client")
	}
	nextCfg := maps.Clone(f.base.cfg)
	if nextCfg == nil {
		nextCfg = config{}
	}
	nextCfg["server.host"] = host
	if port != "" {
		nextCfg["server.port"] = port
	}
	if token != "" {
		nextCfg["client.auth.token"] = token
	}
	f.base = &client{cfg: nextCfg, tls: tlsCfg, access: &f.access}
	return f.rebindHandlersLocked()
}

func (f *liveForwards) applyLocked(p plan, persist func() error) error {
	cfg, e := planConfig(p, f.base.cfg)
	if e != nil {
		return e
	}
	usage := f.ensureUsageLocked()
	added := map[int]*binding{}
	defer func() {
		for _, b := range added {
			b.Close()
		}
	}()
	now := time.Now()
	wanted := map[int]bool{}
	ruleClients := make(map[int]*client, len(p.Rules))
	hasQuota := false
	for _, r := range p.Rules {
		if r.QuotaBytes > 0 {
			hasQuota = true
		}
		if r.Restricted(now) || r.QuotaExceeded(usage.used(r.Port)) {
			continue
		}
		rc, err := f.clientForExitLocked(cfg, r.Exit)
		if err != nil {
			return fmt.Errorf("端口 %d: %w", r.Port, err)
		}
		ruleClients[r.Port] = rc
		wanted[r.Port] = true
		if f.active[r.Port] == nil {
			l, e := net.Listen("tcp", ":"+strconv.Itoa(r.Port))
			if e != nil {
				return fmt.Errorf("端口 %d: %w", r.Port, e)
			}
			added[r.Port] = &binding{Listener: listener{l, f.g}, stop: make(chan struct{})}
		}
	}
	if persist != nil {
		if e := persist(); e != nil {
			return e
		}
	}
	copied := p
	copied.Rules = append([]mapping(nil), p.Rules...)
	f.lastPlan = &copied
	if f.active == nil {
		f.active = map[int]*binding{}
	}
	for _, r := range p.Rules {
		if !wanted[r.Port] {
			f.stopPort(r.Port, true)
			continue
		}
		b := f.active[r.Port]
		if b == nil {
			b = added[r.Port]
			delete(added, r.Port)
			f.active[r.Port] = b
			f.acceptors.Add(1)
			go f.accept(r.Port, b)
		}
		port := r.Port
		if b.guard == nil {
			b.guard = newPortGuard(port, usage, b.stop, r.QuotaBytes, r.RateBps, func() {
				f.enforceQuota(port, b)
			})
		} else {
			b.guard.configure(r.QuotaBytes, r.RateBps)
		}
		guard := b.guard
		next := ruleClients[port]
		m := fixedTarget{strconv.Itoa(port), strings.TrimSpace(r.Target)}
		b.handle = func(c net.Conn) { next.forward(c, m, guard) }
		if b.expiry != nil {
			b.expiry.Stop()
			b.expiry = nil
		}
		b.deadline = r.ExpiresAt
		if deadline := r.ExpiresAt; deadline != nil {
			b.expiry = time.AfterFunc(time.Until(*deadline), func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				if !f.closed && f.active[port] == b && b.deadline == deadline {
					f.stopPort(port, true)
				}
			})
		}
	}
	for port := range f.active {
		if !wanted[port] {
			f.stopPort(port, false)
		}
	}
	f.scheduleMonthResetLocked(hasQuota, now)
	return nil
}

func (f *liveForwards) scheduleMonthResetLocked(hasQuota bool, now time.Time) {
	if f.monthTimer != nil {
		f.monthTimer.Stop()
		f.monthTimer = nil
	}
	if !hasQuota || f.closed {
		return
	}
	delay := time.Until(mgmt.NextMonthStart(now)) + time.Second
	if delay < time.Second {
		delay = time.Second
	}
	f.monthTimer = time.AfterFunc(delay, func() {
		f.reconcile()
	})
}

func (f *liveForwards) enforceQuota(port int, b *binding) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.active[port] != b || b.guard == nil {
		return
	}
	if b.guard.exceeded() {
		log.Printf("port %d reached monthly quota (%d bytes), stopping mapping", port, b.guard.quota.Load())
		f.stopPort(port, true)
	}
}

func (f *liveForwards) reconcile() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconcileLocked()
}

func (f *liveForwards) reconcileLocked() {
	if f.closed || f.lastPlan == nil {
		return
	}
	usage := f.ensureUsageLocked()
	now := time.Now()
	changed := false
	for _, r := range f.lastPlan.Rules {
		shouldRun := !r.Restricted(now) && !r.QuotaExceeded(usage.used(r.Port))
		running := f.active[r.Port] != nil
		if shouldRun != running {
			changed = true
			break
		}
	}
	if changed {
		if e := f.applyLocked(*f.lastPlan, nil); e != nil {
			log.Printf("quota reconcile: %v", e)
		}
	}
}

func (f *liveForwards) syncUsage(month string, remote map[int]int64) {
	f.mu.Lock()
	usage := f.ensureUsageLocked()
	if len(remote) > 0 || month != "" {
		usage.merge(month, remote)
	}
	f.reconcileLocked()
	f.mu.Unlock()
	if err := usage.save(); err != nil {
		log.Printf("usage save: %v", err)
	}
}

func (f *liveForwards) exhaustedPorts() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lastPlan == nil {
		return nil
	}
	usage := f.ensureUsageLocked()
	now := time.Now()
	var out []int
	for _, r := range f.lastPlan.Rules {
		if !r.Restricted(now) && r.QuotaExceeded(usage.used(r.Port)) {
			out = append(out, r.Port)
		}
	}
	sort.Ints(out)
	return out
}

// Called with mu held. Normal mapping removal drains existing sessions.
func (f *liveForwards) stopPort(port int, disconnect bool) {
	if b := f.active[port]; b != nil {
		delete(f.active, port)
		if b.expiry != nil {
			b.expiry.Stop()
			b.expiry = nil
		}
		if disconnect {
			b.stopOnce.Do(func() { close(b.stop) })
		}
		b.Close()
	}
	if disconnect {
		for c := range f.sessions[port] {
			c.Close()
		}
	}
}
func (f *liveForwards) accept(port int, b *binding) {
	defer f.acceptors.Done()
	for {
		c, e := b.Accept()
		f.mu.Lock()
		active := f.active[port] == b
		h := b.handle
		expired := b.deadline != nil && !time.Now().Before(*b.deadline)
		exceeded := b.guard != nil && b.guard.exceeded()
		if active && !expired && !exceeded && e == nil {
			if f.sessions == nil {
				f.sessions = map[int]map[net.Conn]bool{}
			}
			if f.sessions[port] == nil {
				f.sessions[port] = map[net.Conn]bool{}
			}
			f.sessions[port][c] = true
		}
		f.mu.Unlock()
		if e != nil {
			if active && f.onError != nil {
				f.onError(e)
			}
			return
		}
		if !active {
			c.Close()
			return
		}
		if expired || exceeded {
			c.Close()
			continue
		}
		f.g.Add(1)
		go func() {
			defer f.g.Done()
			defer func() {
				c.Close()
				f.mu.Lock()
				delete(f.sessions[port], c)
				if len(f.sessions[port]) == 0 {
					delete(f.sessions, port)
				}
				f.mu.Unlock()
			}()
			h(c)
		}()
	}
}
func (f *liveForwards) close() {
	f.mu.Lock()
	f.closed = true
	if f.monthTimer != nil {
		f.monthTimer.Stop()
		f.monthTimer = nil
	}
	for p := range f.active {
		f.stopPort(p, false)
	}
	usage := f.usage
	f.mu.Unlock()
	f.acceptors.Wait()
	if usage != nil {
		_ = usage.save()
	}
}
func (f *liveForwards) revoke() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastPlan = nil
	if f.monthTimer != nil {
		f.monthTimer.Stop()
		f.monthTimer = nil
	}
	for port := range f.active {
		f.stopPort(port, true)
	}
	for port := range f.sessions {
		f.stopPort(port, true)
	}
}
