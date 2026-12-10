package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	MaxAccessPorts = 512
	MaxAccessHosts = 4096
)

type AccessPolicy struct {
	Mode       string   `json:"mode"` // "off", "blacklist", "whitelist"
	BlockPorts []string `json:"blockPorts,omitempty"`
	BlockHosts []string `json:"blockHosts,omitempty"`
	AllowPorts []string `json:"allowPorts,omitempty"`
	AllowHosts []string `json:"allowHosts,omitempty"`
}

type AccessRevision struct {
	Version string       `json:"version"`
	Policy  AccessPolicy `json:"policy"`
}

type portRange struct {
	lo, hi int
}

type hostPattern struct {
	raw      string
	port     int // 0 means any port
	addr     netip.Addr
	prefix   netip.Prefix
	kind     byte // 'd' domain/suffix, 'c' contains, 'p' prefix, 's' suffix, 'a' addr, 'n' prefix(cidr)
	matchStr string
}

type AccessMatcher struct {
	Mode       string
	blockPorts []portRange
	allowPorts []portRange
	blockHosts []hostPattern
	allowHosts []hostPattern
}

func (p AccessPolicy) Normalize() AccessPolicy {
	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	if mode == "" {
		mode = "off"
	}
	return AccessPolicy{
		Mode:       mode,
		BlockPorts: cleanStrings(p.BlockPorts),
		BlockHosts: cleanStrings(p.BlockHosts),
		AllowPorts: cleanStrings(p.AllowPorts),
		AllowHosts: cleanStrings(p.AllowHosts),
	}
}

func cleanStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || strings.HasPrefix(s, "#") || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p AccessPolicy) Digest() string {
	norm := p.Normalize()
	raw, _ := json.Marshal(norm)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func (p AccessPolicy) Validate() error {
	_, err := p.Compile()
	return err
}

func (p AccessPolicy) Compile() (*AccessMatcher, error) {
	norm := p.Normalize()
	if norm.Mode != "off" && norm.Mode != "blacklist" && norm.Mode != "whitelist" {
		return nil, fmt.Errorf("访问控制模式无效：%s", norm.Mode)
	}
	if len(norm.BlockPorts) > MaxAccessPorts || len(norm.AllowPorts) > MaxAccessPorts {
		return nil, fmt.Errorf("端口规则最多支持 %d 条", MaxAccessPorts)
	}
	if len(norm.BlockHosts) > MaxAccessHosts || len(norm.AllowHosts) > MaxAccessHosts {
		return nil, fmt.Errorf("域名/IP 规则最多支持 %d 条", MaxAccessHosts)
	}
	bp, err := parsePortRanges(norm.BlockPorts)
	if err != nil {
		return nil, fmt.Errorf("黑名单端口无效：%w", err)
	}
	ap, err := parsePortRanges(norm.AllowPorts)
	if err != nil {
		return nil, fmt.Errorf("白名单端口无效：%w", err)
	}
	bh, err := parseHostPatterns(norm.BlockHosts)
	if err != nil {
		return nil, fmt.Errorf("黑名单目标无效：%w", err)
	}
	ah, err := parseHostPatterns(norm.AllowHosts)
	if err != nil {
		return nil, fmt.Errorf("白名单目标无效：%w", err)
	}
	return &AccessMatcher{
		Mode:       norm.Mode,
		blockPorts: bp,
		allowPorts: ap,
		blockHosts: bh,
		allowHosts: ah,
	}, nil
}

func parsePortRanges(items []string) ([]portRange, error) {
	out := make([]portRange, 0, len(items))
	for _, s := range items {
		a, b, hasDash := strings.Cut(s, "-")
		lo, e1 := strconv.Atoi(strings.TrimSpace(a))
		hi := lo
		var e2 error
		if hasDash {
			hi, e2 = strconv.Atoi(strings.TrimSpace(b))
		}
		if e1 != nil || e2 != nil || lo < 1 || hi < lo || hi > 65535 {
			return nil, fmt.Errorf("%q（应为 1-65535 或起止范围如 135-139）", s)
		}
		out = append(out, portRange{lo: lo, hi: hi})
	}
	return out, nil
}

func parseHostPatterns(items []string) ([]hostPattern, error) {
	out := make([]hostPattern, 0, len(items))
	for _, s := range items {
		if len(s) > 255 || strings.ContainsAny(s, " \t\r\n/\\?@#") && !strings.Contains(s, "/") {
			return nil, fmt.Errorf("%q 格式无效", s)
		}
		// Allow CIDR with single slash; reject URLs/paths
		if strings.Contains(s, "/") {
			if strings.Contains(s, "://") {
				return nil, fmt.Errorf("%q 请填写域名、IP 或 CIDR，不要带协议前缀", s)
			}
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%q 不是有效的 CIDR 网段", s)
			}
			out = append(out, hostPattern{raw: s, kind: 'n', prefix: pfx.Masked()})
			continue
		}
		if strings.ContainsAny(s, " \t\r\n\\?@#") {
			return nil, fmt.Errorf("%q 包含非法字符", s)
		}
		hostPart := s
		portNum := 0
		// Check if host:port (be careful with bare IPv6 addresses)
		if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			out = append(out, hostPattern{raw: s, kind: 'a', addr: ip.Unmap()})
			continue
		}
		if h, pStr, err := net.SplitHostPort(s); err == nil {
			n, pe := strconv.Atoi(pStr)
			if pe != nil || n < 1 || n > 65535 || h == "" {
				return nil, fmt.Errorf("%q 端口无效", s)
			}
			hostPart = h
			portNum = n
		} else if strings.Contains(s, ":") {
			return nil, fmt.Errorf("%q 格式无效", s)
		}
		if ip, err := netip.ParseAddr(strings.Trim(hostPart, "[]")); err == nil {
			out = append(out, hostPattern{raw: s, port: portNum, kind: 'a', addr: ip.Unmap()})
			continue
		}
		hostPart = strings.TrimSuffix(hostPart, ".")
		if hostPart == "" {
			return nil, fmt.Errorf("%q 不能为空", s)
		}
		switch {
		case strings.HasPrefix(hostPart, "*.") && len(hostPart) > 2 && !strings.Contains(hostPart[2:], "*"):
			out = append(out, hostPattern{raw: s, port: portNum, kind: 'd', matchStr: hostPart[2:]})
		case strings.HasPrefix(hostPart, ".") && len(hostPart) > 1 && !strings.Contains(hostPart[1:], "*"):
			out = append(out, hostPattern{raw: s, port: portNum, kind: 'd', matchStr: hostPart[1:]})
		case strings.HasPrefix(hostPart, "*") && strings.HasSuffix(hostPart, "*") && len(hostPart) > 2:
			sub := hostPart[1 : len(hostPart)-1]
			if strings.Contains(sub, "*") {
				return nil, fmt.Errorf("%q 通配符过多", s)
			}
			out = append(out, hostPattern{raw: s, port: portNum, kind: 'c', matchStr: sub})
		case strings.HasPrefix(hostPart, "*") && len(hostPart) > 1:
			sub := hostPart[1:]
			if strings.Contains(sub, "*") {
				return nil, fmt.Errorf("%q 通配符过多", s)
			}
			out = append(out, hostPattern{raw: s, port: portNum, kind: 's', matchStr: sub})
		case strings.HasSuffix(hostPart, "*") && len(hostPart) > 1:
			sub := hostPart[:len(hostPart)-1]
			if strings.Contains(sub, "*") {
				return nil, fmt.Errorf("%q 通配符过多", s)
			}
			out = append(out, hostPattern{raw: s, port: portNum, kind: 'p', matchStr: sub})
		case strings.Contains(hostPart, "*"):
			return nil, fmt.Errorf("%q 不支持的通配符位置", s)
		default:
			out = append(out, hostPattern{raw: s, port: portNum, kind: 'd', matchStr: hostPart})
		}
	}
	return out, nil
}

func (m *AccessMatcher) Active() bool {
	return m != nil && m.Mode != "" && m.Mode != "off"
}

func matchPorts(ranges []portRange, port int) bool {
	if port <= 0 {
		return false
	}
	for _, r := range ranges {
		if port >= r.lo && port <= r.hi {
			return true
		}
	}
	return false
}

func matchHosts(patterns []hostPattern, host string, port int) bool {
	if len(patterns) == 0 {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if h == "" {
		return false
	}
	ip, ipErr := netip.ParseAddr(h)
	isIP := ipErr == nil
	if isIP {
		ip = ip.Unmap()
	}
	for _, p := range patterns {
		if p.port != 0 && p.port != port {
			continue
		}
		switch p.kind {
		case 'a':
			if isIP && ip == p.addr {
				return true
			}
		case 'n':
			if isIP && p.prefix.Contains(ip) {
				return true
			}
		case 'd':
			if h == p.matchStr || (len(h) > len(p.matchStr) && strings.HasSuffix(h, p.matchStr) && h[len(h)-len(p.matchStr)-1] == '.') {
				return true
			}
		case 'c':
			if strings.Contains(h, p.matchStr) {
				return true
			}
		case 'p':
			if strings.HasPrefix(h, p.matchStr) {
				return true
			}
		case 's':
			if strings.HasSuffix(h, p.matchStr) {
				return true
			}
		}
	}
	return false
}

// Allow checks whether an end-user destination (host, port) is permitted.
func (m *AccessMatcher) Allow(host string, port int) bool {
	if !m.Active() {
		return true
	}
	blocked := matchPorts(m.blockPorts, port) || matchHosts(m.blockHosts, host, port)
	allowed := matchPorts(m.allowPorts, port) || matchHosts(m.allowHosts, host, port)
	switch m.Mode {
	case "blacklist":
		if allowed {
			return true
		}
		return !blocked
	case "whitelist":
		if blocked {
			return false
		}
		return allowed
	default:
		return true
	}
}

// AllowLanding checks a fixed-forward landing proxy target (m.addr) before
// peeking inner protocol bytes. In whitelist mode, we only block explicit
// blacklist matches so the landing proxy itself isn't rejected before inner
// SOCKS5/HTTP/TLS destinations are inspected.
func (m *AccessMatcher) AllowLanding(host string, port int) bool {
	if !m.Active() {
		return true
	}
	if matchPorts(m.allowPorts, port) || matchHosts(m.allowHosts, host, port) {
		if m.Mode == "blacklist" {
			return true
		}
	}
	if matchPorts(m.blockPorts, port) || matchHosts(m.blockHosts, host, port) {
		return false
	}
	return true
}
