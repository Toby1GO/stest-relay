package main

import (
	"encoding/json"
	"maps"
	"net"
	"os"
	mgmt "stest-relay/internal/control"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// tokenBucket implements a cancellable, dynamically reconfigurable byte-rate limiter.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second; <= 0 means unlimited
	burst  float64
	tokens float64
	last   time.Time
	wake   chan struct{}
}

func newTokenBucket(bps int64) *tokenBucket {
	b := &tokenBucket{wake: make(chan struct{})}
	b.setRate(bps)
	return b
}

func bucketBurst(bps int64) float64 {
	if bps <= 0 {
		return 0
	}
	burst := float64(bps) / 4
	if burst < 1024 {
		burst = 1024
	}
	if burst > 4<<20 {
		burst = 4 << 20
	}
	return burst
}

func (b *tokenBucket) setRate(bps int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if bps <= 0 {
		if b.rate != 0 {
			b.rate = 0
			b.burst = 0
			b.tokens = 0
			close(b.wake)
			b.wake = make(chan struct{})
		}
		return
	}
	nextRate := float64(bps)
	nextBurst := bucketBurst(bps)
	if b.rate == nextRate && b.burst == nextBurst {
		return
	}
	now := time.Now()
	if b.rate > 0 && !b.last.IsZero() && now.After(b.last) {
		b.tokens += now.Sub(b.last).Seconds() * b.rate
	}
	if b.rate == 0 || b.last.IsZero() {
		b.tokens = nextBurst
	} else if b.tokens > nextBurst {
		b.tokens = nextBurst
	}
	b.rate = nextRate
	b.burst = nextBurst
	b.last = now
	close(b.wake)
	b.wake = make(chan struct{})
}

func (b *tokenBucket) maxChunk() int {
	b.mu.Lock()
	r := b.rate
	b.mu.Unlock()
	if r <= 0 {
		return 0
	}
	c := int(r / 10)
	if c < 1024 {
		return 1024
	}
	if c > chunk {
		return chunk
	}
	return c
}

func (b *tokenBucket) wait(n int, stop1, stop2 <-chan struct{}) error {
	if n <= 0 {
		return nil
	}
	rem := float64(n)
	for rem > 0 {
		b.mu.Lock()
		if b.rate <= 0 {
			b.mu.Unlock()
			return nil
		}
		now := time.Now()
		if !b.last.IsZero() && now.After(b.last) {
			b.tokens += now.Sub(b.last).Seconds() * b.rate
			if b.tokens > b.burst {
				b.tokens = b.burst
			}
		}
		b.last = now
		if b.tokens >= rem {
			b.tokens -= rem
			b.mu.Unlock()
			return nil
		}
		if b.tokens > 0 {
			rem -= b.tokens
			b.tokens = 0
		}
		need := min(rem, b.burst)
		delay := time.Duration(need / b.rate * float64(time.Second))
		if delay < time.Millisecond {
			delay = time.Millisecond
		}
		wake := b.wake
		b.mu.Unlock()

		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-stop1:
			timer.Stop()
			return net.ErrClosed
		case <-stop2:
			timer.Stop()
			return net.ErrClosed
		}
	}
	return nil
}

// usageStore persists per-port monthly byte totals on entry node A so quota
// enforcement is immediate, survives restarts, and stays aligned with center billing.
type usageStore struct {
	mu    sync.Mutex
	path  string
	month string
	ports map[int]int64
	dirty bool
}

type usageSnapshot struct {
	Month string        `json:"month"`
	Ports map[int]int64 `json:"ports"`
}

func usageCachePath(cachePath string) string {
	if cachePath == "" {
		return ""
	}
	if base, ok := strings.CutSuffix(cachePath, ".json"); ok {
		return base + "-usage.json"
	}
	return cachePath + "-usage.json"
}

func newUsageStore(path string) (*usageStore, error) {
	nowMonth := mgmt.Month(time.Now())
	u := &usageStore{path: path, month: nowMonth, ports: map[int]int64{}}
	if path == "" {
		return u, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return u, nil
	}
	if err != nil {
		return nil, err
	}
	var snap usageSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	if snap.Month == nowMonth && snap.Ports != nil {
		u.ports = snap.Ports
	}
	return u, nil
}

func (u *usageStore) rolloverLocked(now time.Time) bool {
	m := mgmt.Month(now)
	if m != u.month {
		u.month = m
		u.ports = map[int]int64{}
		u.dirty = true
		return true
	}
	return false
}

func (u *usageStore) add(port int, n int64) int64 {
	if n <= 0 {
		return u.used(port)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rolloverLocked(time.Now())
	u.ports[port] += n
	u.dirty = true
	return u.ports[port]
}

func (u *usageStore) used(port int) int64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rolloverLocked(time.Now())
	return u.ports[port]
}

func (u *usageStore) merge(month string, remote map[int]int64) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	changed := u.rolloverLocked(time.Now())
	if month != "" && month != u.month {
		return changed
	}
	for port, val := range remote {
		if val > u.ports[port] {
			u.ports[port] = val
			u.dirty = true
			changed = true
		}
	}
	return changed
}

func (u *usageStore) save() error {
	u.mu.Lock()
	if u.path == "" || !u.dirty {
		u.mu.Unlock()
		return nil
	}
	snap := usageSnapshot{Month: u.month, Ports: maps.Clone(u.ports)}
	u.dirty = false
	path := u.path
	u.mu.Unlock()
	if err := mgmt.SaveJSON(path, snap); err != nil {
		u.mu.Lock()
		u.dirty = true
		u.mu.Unlock()
		return err
	}
	return nil
}

// portGuard enforces a single mapping's shared bandwidth cap and monthly quota.
type portGuard struct {
	port       int
	usage      *usageStore
	stop       <-chan struct{}
	up         *tokenBucket
	down       *tokenBucket
	quota      atomic.Int64
	onExceeded func()
	exceedOnce sync.Once
}

func newPortGuard(port int, usage *usageStore, stop <-chan struct{}, quotaBytes, rateBps int64, onExceeded func()) *portGuard {
	g := &portGuard{
		port:       port,
		usage:      usage,
		stop:       stop,
		up:         newTokenBucket(rateBps),
		down:       newTokenBucket(rateBps),
		onExceeded: onExceeded,
	}
	g.quota.Store(quotaBytes)
	return g
}

func (g *portGuard) configure(quotaBytes, rateBps int64) {
	g.quota.Store(quotaBytes)
	g.up.setRate(rateBps)
	g.down.setRate(rateBps)
}

func (g *portGuard) exceeded() bool {
	q := g.quota.Load()
	return q > 0 && g.usage != nil && g.usage.used(g.port) >= q
}

func (g *portGuard) record(n int) bool {
	if n <= 0 || g.usage == nil {
		return false
	}
	used := g.usage.add(g.port, int64(n))
	if q := g.quota.Load(); q > 0 && used >= q {
		if g.onExceeded != nil {
			g.exceedOnce.Do(func() { go g.onExceeded() })
		}
		return true
	}
	return false
}

func (g *portGuard) waitUp(n int, connDone <-chan struct{}) error {
	return g.up.wait(n, g.stop, connDone)
}

func (g *portGuard) waitDown(n int, connDone <-chan struct{}) error {
	return g.down.wait(n, g.stop, connDone)
}

type guardedConn struct {
	net.Conn
	guard     *portGuard
	done      chan struct{}
	closeOnce sync.Once
}

func newGuardedConn(c net.Conn, g *portGuard) *guardedConn {
	return &guardedConn{Conn: c, guard: g, done: make(chan struct{})}
}

func (c *guardedConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func (c *guardedConn) Read(p []byte) (int, error) {
	if c.guard.exceeded() {
		return 0, net.ErrClosed
	}
	if mc := c.guard.up.maxChunk(); mc > 0 && len(p) > mc {
		p = p[:mc]
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if c.guard.record(n) {
			return n, net.ErrClosed
		}
		if we := c.guard.waitUp(n, c.done); we != nil {
			return n, we
		}
	}
	return n, err
}

func (c *guardedConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if c.guard.exceeded() {
			return total, net.ErrClosed
		}
		k := len(p)
		if mc := c.guard.down.maxChunk(); mc > 0 && k > mc {
			k = mc
		}
		if err := c.guard.waitDown(k, c.done); err != nil {
			return total, err
		}
		n, err := c.Conn.Write(p[:k])
		if n > 0 {
			total += n
			if c.guard.record(n) {
				return total, net.ErrClosed
			}
		}
		if err != nil {
			return total, err
		}
		p = p[k:]
	}
	return total, nil
}
