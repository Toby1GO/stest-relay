package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type peekConn struct {
	net.Conn
	r io.Reader
}

func (p *peekConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func parseUDPPacketTarget(p []byte) (string, int, bool) {
	if !validPacket(p) {
		return "", 0, false
	}
	switch p[3] {
	case 1:
		return net.IP(p[4:8]).String(), int(binary.BigEndian.Uint16(p[8:10])), true
	case 4:
		return net.IP(p[4:20]).String(), int(binary.BigEndian.Uint16(p[20:22])), true
	case 3:
		l := int(p[4])
		return string(p[5 : 5+l]), int(binary.BigEndian.Uint16(p[5+l : 7+l])), true
	}
	return "", 0, false
}

func isSOCKS5Greeting(b []byte) bool {
	if len(b) < 3 || b[0] != 5 {
		return false
	}
	n := int(b[1])
	if n < 1 || n > 16 || len(b) < 2+n {
		return false
	}
	for _, m := range b[2 : 2+n] {
		if m > 0x09 && (m < 0x80 || m == 0xff) {
			return false
		}
	}
	return true
}

func looksLikeHTTPPrefix(b []byte) bool {
	for _, p := range []string{"CONNECT ", "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "} {
		if len(b) >= len(p) && string(b[:len(p)]) == p {
			return true
		}
		if len(b) < len(p) && strings.HasPrefix(p, string(b)) {
			return true
		}
	}
	return false
}

func readHTTPHeaderBlock(br *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	const maxHeader = 64 << 10
	for buf.Len() < maxHeader {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			buf.Write(line)
			if bytes.HasSuffix(buf.Bytes(), []byte("\r\n\r\n")) || bytes.HasSuffix(buf.Bytes(), []byte("\n\n")) {
				return buf.Bytes(), nil
			}
		}
		if err != nil {
			if buf.Len() > 0 {
				return buf.Bytes(), nil
			}
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func parseHTTPTarget(raw []byte) (string, int, bool) {
	text := string(raw)
	firstLine, rest, _ := strings.Cut(text, "\n")
	firstLine = strings.TrimRight(firstLine, "\r")
	parts := strings.Fields(firstLine)
	if len(parts) < 2 {
		return "", 0, false
	}
	method, target := parts[0], parts[1]
	if method == "CONNECT" {
		if h, pStr, err := net.SplitHostPort(target); err == nil {
			if p, pe := strconv.Atoi(pStr); pe == nil && p >= 1 && p <= 65535 {
				return h, p, true
			}
		}
		return strings.Trim(target, "[]"), 443, target != ""
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			defPort := 80
			if u.Scheme == "https" {
				defPort = 443
			}
			if h, pStr, err := net.SplitHostPort(u.Host); err == nil {
				if p, pe := strconv.Atoi(pStr); pe == nil && p >= 1 && p <= 65535 {
					return h, p, true
				}
			}
			return u.Hostname(), defPort, u.Hostname() != ""
		}
	}
	for _, line := range strings.Split(rest, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			hostVal := strings.TrimSpace(line[5:])
			if h, pStr, err := net.SplitHostPort(hostVal); err == nil {
				if p, pe := strconv.Atoi(pStr); pe == nil && p >= 1 && p <= 65535 {
					return h, p, true
				}
			}
			return strings.Trim(hostVal, "[]"), 80, hostVal != ""
		}
	}
	return "", 0, false
}

func readTLSClientHello(br *bufio.Reader) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return hdr, nil
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n <= 0 || n > 16384+2048 {
		return hdr, nil
	}
	body := make([]byte, n)
	readN, err := io.ReadFull(br, body)
	out := append(hdr, body[:readN]...)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return out, err
	}
	return out, nil
}

func extractTLSSNI(record []byte) string {
	if len(record) < 5+4+2+32+1 || record[0] != 0x16 || record[5] != 0x01 {
		return ""
	}
	p := 5 + 4 + 2 + 32 // skip record hdr(5), handshake hdr(4), version(2), random(32)
	if p >= len(record) {
		return ""
	}
	sessLen := int(record[p])
	p += 1 + sessLen
	if p+2 > len(record) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(record[p : p+2]))
	p += 2 + csLen
	if p >= len(record) {
		return ""
	}
	compLen := int(record[p])
	p += 1 + compLen
	if p+2 > len(record) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(record[p : p+2]))
	p += 2
	end := min(len(record), p+extTotal)
	for p+4 <= end {
		extType := binary.BigEndian.Uint16(record[p : p+2])
		extLen := int(binary.BigEndian.Uint16(record[p+2 : p+4]))
		p += 4
		if p+extLen > end {
			return ""
		}
		if extType == 0 && extLen >= 5 { // server_name extension
			listLen := int(binary.BigEndian.Uint16(record[p : p+2]))
			q := p + 2
			qEnd := min(p+extLen, q+listLen)
			for q+3 <= qEnd {
				nameType := record[q]
				nameLen := int(binary.BigEndian.Uint16(record[q+1 : q+3]))
				q += 3
				if q+nameLen > qEnd {
					return ""
				}
				if nameType == 0 {
					return string(record[q : q+nameLen])
				}
				q += nameLen
			}
		}
		p += extLen
	}
	return ""
}

func (c *client) inspectSOCKS5TCP(local, peer net.Conn, port string, guard *portGuard) {
	deadline := time.Now().Add(setupTimeout)
	local.SetDeadline(deadline)
	peer.SetDeadline(deadline)
	if !negotiateSOCKS(local, peer) {
		return
	}
	req, host, targetPort, err := socksMessage(local)
	if err != nil {
		return
	}
	if req[1] == 1 && !c.accessAllowed(host, targetPort) {
		log.Printf("access blocked port %s -> %s:%d (socks5)", port, host, targetPort)
		local.Write(socksEndpoint(2, net.IPv4zero, 0))
		return
	}
	if _, err = peer.Write(req); err != nil {
		return
	}
	local.SetDeadline(time.Time{})
	peer.SetDeadline(time.Time{})
	if guard != nil {
		local = newGuardedConn(local, guard)
	}
	relay(local, local, peer)
}

func (c *client) forwardFiltered(local net.Conn, m fixedTarget, rawKind byte, tunnelAddr string, guard *portGuard) {
	landingHost, landingPortStr, _ := net.SplitHostPort(m.addr)
	landingPort, _ := strconv.Atoi(landingPortStr)
	if !c.landingAllowed(landingHost, landingPort) {
		log.Printf("access blocked port %s -> %s (landing)", m.port, m.addr)
		return
	}

	br := bufio.NewReaderSize(local, 4096)
	_ = local.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	head, err := br.Peek(2)
	_ = local.SetReadDeadline(time.Time{})
	if err != nil {
		if os.IsTimeout(err) {
			// Server-speaks-first protocol (e.g., banner-first TCP): check landing target directly.
			if !c.accessAllowed(landingHost, landingPort) {
				log.Printf("access blocked port %s -> %s (tcp)", m.port, m.addr)
				return
			}
			c.relayRawForward(local, br, rawKind, tunnelAddr, nil, m.port, guard)
		}
		return
	}

	// 1. SOCKS5 over TCP forwarding
	if head[0] == 5 && head[1] >= 1 && head[1] <= 16 {
		_ = local.SetReadDeadline(time.Now().Add(setupTimeout))
		greeting, gErr := br.Peek(2 + int(head[1]))
		_ = local.SetReadDeadline(time.Time{})
		if gErr == nil && isSOCKS5Greeting(greeting) {
			peer, err := c.openTunnel(rawKind, tunnelAddr)
			if err != nil {
				log.Printf("fixed TCP port %s: %v", m.port, err)
				return
			}
			defer peer.Close()
			c.inspectSOCKS5TCP(&peekConn{Conn: local, r: br}, &stream{Conn: peer}, m.port, guard)
			return
		}
	}

	// 2. HTTP / HTTPS CONNECT proxy traffic
	if looksLikeHTTPPrefix(head) {
		_ = local.SetReadDeadline(time.Now().Add(setupTimeout))
		rawHdr, hErr := readHTTPHeaderBlock(br)
		_ = local.SetReadDeadline(time.Time{})
		if hErr != nil {
			return
		}
		if host, port, ok := parseHTTPTarget(rawHdr); ok {
			if !c.accessAllowed(host, port) {
				log.Printf("access blocked port %s -> %s:%d (http)", m.port, host, port)
				_, _ = local.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by access policy\r\n"))
				return
			}
			c.relayRawForward(local, br, rawKind, tunnelAddr, rawHdr, m.port, guard)
			return
		}
		if !c.accessAllowed(landingHost, landingPort) {
			log.Printf("access blocked port %s -> %s (tcp)", m.port, m.addr)
			return
		}
		c.relayRawForward(local, br, rawKind, tunnelAddr, rawHdr, m.port, guard)
		return
	}

	// 3. Direct TLS ClientHello (SNI inspection)
	if head[0] == 0x16 && head[1] == 0x03 {
		_ = local.SetReadDeadline(time.Now().Add(setupTimeout))
		rawTLS, tErr := readTLSClientHello(br)
		_ = local.SetReadDeadline(time.Time{})
		if tErr != nil && len(rawTLS) == 0 {
			return
		}
		sni := extractTLSSNI(rawTLS)
		checkHost := landingHost
		if sni != "" {
			checkHost = sni
		}
		if !c.accessAllowed(checkHost, landingPort) {
			log.Printf("access blocked port %s -> %s:%d (tls)", m.port, checkHost, landingPort)
			return
		}
		c.relayRawForward(local, br, rawKind, tunnelAddr, rawTLS, m.port, guard)
		return
	}

	// 4. Other raw TCP protocol
	if !c.accessAllowed(landingHost, landingPort) {
		log.Printf("access blocked port %s -> %s (tcp)", m.port, m.addr)
		return
	}
	c.relayRawForward(local, br, rawKind, tunnelAddr, nil, m.port, guard)
}

func (c *client) relayRawForward(local net.Conn, br *bufio.Reader, rawKind byte, tunnelAddr string, prefix []byte, port string, guard *portGuard) {
	peer, err := c.openTunnel(rawKind, tunnelAddr)
	if err != nil {
		log.Printf("fixed TCP port %s: %v", port, err)
		return
	}
	tun := &stream{Conn: peer}
	if len(prefix) > 0 {
		if _, err := tun.Write(prefix); err != nil {
			peer.Close()
			return
		}
	}
	if guard != nil {
		wrapped := newGuardedConn(&peekConn{Conn: local, r: br}, guard)
		relay(wrapped, wrapped, tun)
		return
	}
	relay(local, br, tun)
}
