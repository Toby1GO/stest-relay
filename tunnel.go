package main

import (
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	mgmt "stest-relay/internal/control"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var errBlocked = errors.New("destination blocked")

func validTarget(addr string) bool {
	h, p, e := net.SplitHostPort(addr)
	n, e2 := strconv.Atoi(p)
	return e == nil && h != "" && e2 == nil && n > 0 && n <= 65535
}

type client struct {
	cfg    config
	tls    *tls.Config
	rules  rules
	access *atomic.Pointer[mgmt.AccessMatcher]
}

func (c *client) accessMatcher() *mgmt.AccessMatcher {
	if c == nil || c.access == nil {
		return nil
	}
	return c.access.Load()
}

func (c *client) hasAccessPolicy() bool {
	m := c.accessMatcher()
	return m != nil && m.Active()
}

func (c *client) accessAllowed(host string, port int) bool {
	m := c.accessMatcher()
	return m == nil || m.Allow(host, port)
}

func (c *client) landingAllowed(host string, port int) bool {
	m := c.accessMatcher()
	return m == nil || m.AllowLanding(host, port)
}

func (c *client) dial(addr string) (net.Conn, error) {
	if !validTarget(addr) {
		return nil, errors.New("invalid destination")
	}
	h, pStr, _ := net.SplitHostPort(addr)
	if p, pe := strconv.Atoi(pStr); pe == nil && !c.accessAllowed(h, p) {
		return nil, errBlocked
	}
	switch c.rules.route(h) {
	case "block":
		return nil, errBlocked
	case "direct":
		return net.DialTimeout("tcp", addr, setupTimeout)
	}
	return c.dialTunnel(addr)
}

// dialTunnel always reaches the target from B; fixed forwards must never fall back to A.
func (c *client) dialTunnel(addr string) (net.Conn, error) {
	raw, e := c.openTunnel(connect, addr)
	if e != nil {
		return nil, e
	}
	return &stream{Conn: raw}, nil
}
func (c *client) openTunnel(kind byte, addr string) (net.Conn, error) {
	raw, e := tls.DialWithDialer(&net.Dialer{Timeout: setupTimeout}, "tcp", net.JoinHostPort(c.cfg.v("server.host", "127.0.0.1"), c.cfg.port("server.port")), c.tls)
	if e != nil {
		return nil, e
	}
	raw.SetDeadline(time.Now().Add(setupTimeout))
	if e = send(raw, auth, []byte(c.cfg.v("client.auth.token", ""))); e == nil {
		e = send(raw, kind, []byte(addr))
	}
	if e == nil {
		var t byte
		var reason string
		t, reason, e = control(raw)
		if e == nil && t != success {
			e = fmt.Errorf("tunnel refused: %s", reason)
		}
	}
	if e != nil {
		raw.Close()
		return nil, e
	}
	raw.SetDeadline(time.Time{})
	return raw, nil
}
func serveTunnel(raw net.Conn, tokens []string, m *monitor) {
	raw.SetDeadline(time.Now().Add(setupTimeout))
	t, token, e := control(raw)
	if e != nil || t != auth {
		return
	}
	var allowed bool
	var owner string
	if m != nil && m.meter != nil {
		allowed, owner = m.meter.authenticate(token, tokens)
	} else {
		ok := 0
		for _, s := range tokens {
			ok |= subtle.ConstantTimeCompare([]byte(s), []byte(token))
		}
		allowed = ok == 1
	}
	if !allowed {
		send(raw, failure, []byte("token验证失败"))
		return
	}
	t, addr, e := control(raw)
	count := func(in bool, n int) { m.add(token, in, n) }
	if t == meteredConnect || t == meteredSocks {
		portText, target, found := strings.Cut(addr, " ")
		port, pe := strconv.Atoi(portText)
		if m == nil || m.meter == nil || owner == "" || !found || pe != nil || port < 1 || port > 65535 {
			send(raw, failure, []byte("meter identity rejected"))
			return
		}
		count = func(in bool, n int) { m.add(token, in, n); m.meter.add(owner, port, in, n) }
		addr = target
		if t == meteredConnect {
			t = connect
		} else {
			t = socksForward
		}
	}
	if e != nil || (t != connect && t != socksForward) || !validTarget(addr) {
		send(raw, failure, []byte("invalid destination"))
		return
	}
	peer, e := net.DialTimeout("tcp", addr, setupTimeout)
	if e != nil {
		send(raw, failure, []byte("connection failed"))
		return
	}
	defer peer.Close()
	if send(raw, success, nil) != nil {
		return
	}
	raw.SetDeadline(time.Time{})
	if t == socksForward {
		socksBridge(raw, peer, nil, count, nil)
		return
	}
	s := &stream{Conn: raw, count: count}
	relay(peer, peer, s)
}
