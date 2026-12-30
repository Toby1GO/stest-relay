package center

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"stest-relay/install"
	"stest-relay/internal/control"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed web/vue.global.prod.js
var vueJS []byte

//go:embed web/console.css
var consoleCSS []byte

//go:embed web/index.html
var centerPage []byte

type revision = control.Revision
type plan = control.Plan
type entry struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}
type managedNode struct {
	Install       *enrollment          `json:"enrollment,omitempty"`
	Role          string               `json:"role,omitempty"`
	ID            string               `json:"id"`
	Region        string               `json:"region"`
	Secret        string               `json:"secret,omitempty"` // only the hash is stored
	Desired       *revision            `json:"desired"`
	Upstream      *control.Upstream    `json:"upstream,omitempty"`
	ExtraExits    map[string]extraExit `json:"extraExits,omitempty"`
	Migration     *migration           `json:"migration,omitempty"`
	RevokedStatic []string             `json:"revokedStatic,omitempty"`
	Incarnation   int                  `json:"incarnation,omitempty"`
	RetireSecret  string               `json:"retireSecret,omitempty"`
	RetireUntil   time.Time            `json:"retireUntil,omitempty"`
	RetireIncarn  int                  `json:"retireIncarn,omitempty"`
	History       []entry              `json:"history"`
}
type heartbeat = control.Heartbeat
type observed struct {
	heartbeat
	Seen            time.Time `json:"seen"`
	PortPolicy      bool      `json:"portPolicy"`
	TrafficPolicy   bool      `json:"trafficPolicy"`
	UpstreamPolicy  bool      `json:"upstreamPolicy"`
	AccessPolicy    bool      `json:"accessPolicy"`
	MultiExitPolicy bool      `json:"multiExitPolicy"`
	ExitSync        bool      `json:"exitSync"`
	Port            int       `json:"port,omitempty"`
	Version         string    `json:"version,omitempty"`
}
type center struct {
	bootstrapURL, pin, centerPEM string
	book                         book
	access                       accessStore
	probes                       map[string]probe
	mu                           sync.Mutex
	nodes                        map[string]managedNode
	live                         map[string]observed
	liveStaged                   map[string]observed
	path                         string
	auth                         *sessions
}

func nonce() (string, error) {
	var b [24]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}
func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func readBody(w http.ResponseWriter, r *http.Request, v any) error {
	return readBodyLimit(w, r, v, 1<<20)
}
func readBodyLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if e := dec.Decode(v); e != nil {
		return e
	}
	if e := dec.Decode(&struct{}{}); e != io.EOF {
		return errors.New("无效的 JSON")
	}
	return nil
}
func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func (c *center) commit(n managedNode, msg string) error {
	h := append([]entry{{time.Now().UTC(), msg}}, n.History...)
	n.History = h[:min(40, len(h))]
	old, ok := c.nodes[n.ID]
	c.nodes[n.ID] = n
	if e := control.SaveJSON(c.path, c.nodes); e != nil {
		if ok {
			c.nodes[n.ID] = old
		} else {
			delete(c.nodes, n.ID)
		}
		return e
	}
	return nil
}
func (c *center) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if strings.HasPrefix(r.URL.Path, "/install/files/") && (r.Method == "GET" || r.Method == "HEAD") {
		install.Serve(w, r)
		return
	}
	if (r.URL.Path == "/install/redeem" || r.URL.Path == "/install/certificate") && r.Method == "POST" {
		c.bootstrap(w, r)
		return
	}
	if r.URL.Path == "/agent/exit" && r.Method == "POST" {
		c.exitReport(w, r)
		return
	}
	if r.URL.Path == "/agent/sync" && r.Method == "POST" {
		c.sync(w, r)
		return
	}
	sess, ok := c.auth.gate(w, r)
	if !ok {
		return
	}
	if r.URL.Path == "/console.css" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(consoleCSS)
		return
	}
	if r.URL.Path == "/vue.js" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/javascript")
		w.Write(vueJS)
		return
	}
	if r.URL.Path == "/" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(centerPage)
		return
	}
	if r.Method == "POST" && (r.Header.Get("X-Center-Request") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")) {
		http.Error(w, "需要管理页面请求", 403)
		return
	}
	requireAdmin := func() bool {
		if !sess.Admin {
			http.Error(w, "需要管理员权限", 403)
			return false
		}
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case r.URL.Path == "/api/me" && r.Method == "GET":
		jsonOut(w, c.auth.me(sess))
	case r.URL.Path == "/api/users" && r.Method == "GET":
		if !requireAdmin() {
			return
		}
		jsonOut(w, c.auth.listUsers())
	case r.URL.Path == "/api/users" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		var in struct {
			Username string   `json:"username"`
			Password string   `json:"password"`
			Note     string   `json:"note"`
			Nodes    []string `json:"nodes"`
		}
		if readBody(w, r, &in) != nil {
			http.Error(w, "请求格式错误", 400)
			return
		}
		for _, id := range in.Nodes {
			if _, exists := c.nodes[strings.TrimSpace(id)]; !exists {
				http.Error(w, "包含不存在的节点标识", 400)
				return
			}
		}
		u, code, msg := c.auth.createUser(in.Username, in.Password, in.Note, in.Nodes)
		if code != 200 {
			http.Error(w, msg, code)
			return
		}
		jsonOut(w, u)
	case r.URL.Path == "/api/users/update" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		var in struct {
			Username string   `json:"username"`
			Password string   `json:"password"`
			Note     string   `json:"note"`
			Nodes    []string `json:"nodes"`
			Disabled bool     `json:"disabled"`
		}
		if readBody(w, r, &in) != nil {
			http.Error(w, "请求格式错误", 400)
			return
		}
		for _, id := range in.Nodes {
			if _, exists := c.nodes[strings.TrimSpace(id)]; !exists {
				http.Error(w, "包含不存在的节点标识", 400)
				return
			}
		}
		u, code, msg := c.auth.updateUser(in.Username, in.Password, in.Note, in.Nodes, in.Disabled)
		if code != 200 {
			http.Error(w, msg, code)
			return
		}
		jsonOut(w, u)
	case r.URL.Path == "/api/users/delete" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		var in struct {
			Username string `json:"username"`
		}
		if readBody(w, r, &in) != nil {
			http.Error(w, "请求格式错误", 400)
			return
		}
		if code, msg := c.auth.deleteUser(in.Username); code != 200 {
			http.Error(w, msg, code)
			return
		}
		jsonOut(w, struct{}{})
	case r.URL.Path == "/api/pair" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.pair(w, r)
	case r.URL.Path == "/api/nodes/attach" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.attachClient(w, r)
	case r.URL.Path == "/api/nodes/upstream" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.switchUpstream(w, r)
	case r.URL.Path == "/api/nodes/exits" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.manageExtraExits(w, r)
	case r.URL.Path == "/api/nodes/migrate" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.startMigration(w, r)
	case r.URL.Path == "/api/nodes/migrate/renew" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.renewMigration(w, r)
	case r.URL.Path == "/api/nodes/migrate/complete" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.completeMigration(w, r)
	case r.URL.Path == "/api/nodes/migrate/cancel" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.cancelMigration(w, r)
	case r.URL.Path == "/api/nodes/install" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.renewInstall(w, r)
	case r.URL.Path == "/api/nodes/rename" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		var in struct{ ID, Generation, Region string }
		if readBody(w, r, &in) != nil || len([]rune(in.Region)) > 80 {
			http.Error(w, "区域名称无效", 400)
			return
		}
		n, ok := c.nodes[in.ID]
		if !ok || digest(n.Secret) != in.Generation {
			http.Error(w, "节点已变更，请刷新", 409)
			return
		}
		n.Region = strings.TrimSpace(in.Region)
		if c.commit(n, "已编辑区域名称") != nil {
			http.Error(w, "保存失败", 500)
			return
		}
		jsonOut(w, struct{}{})
	case r.URL.Path == "/api/access" && r.Method == "GET":
		if !requireAdmin() {
			return
		}
		c.getAccess(w, r)
	case r.URL.Path == "/api/access" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.saveAccess(w, r)
	case r.URL.Path == "/api/billing" && r.Method == "GET":
		c.billing(w, r, c.auth.allowedNodes(sess))
	case r.URL.Path == "/api/rate" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.setRate(w, r)
	case r.URL.Path == "/api/nodes" && r.Method == "GET":
		type migrationView struct {
			Host           string            `json:"host"`
			ConnectHost    string            `json:"connectHost,omitempty"`
			ClientHosts    map[string]string `json:"clientHosts,omitempty"`
			StartedAt      time.Time         `json:"startedAt"`
			Until          time.Time         `json:"until"`
			Ready          bool              `json:"ready"`
			ReadyAt        time.Time         `json:"readyAt,omitempty"`
			PendingInstall bool              `json:"pendingInstall"`
			Online         bool              `json:"online"`
			StagedB        string            `json:"stagedB,omitempty"`
		}
		type extraExitView struct {
			ID          string `json:"id"`
			Region      string `json:"region,omitempty"`
			Host        string `json:"host,omitempty"`
			ConnectHost string `json:"connectHost,omitempty"`
		}
		type row struct {
			Usage          *control.Bytes  `json:"usage,omitempty"`
			PortUsage      map[int]int64   `json:"portUsage,omitempty"`
			Host           string          `json:"host,omitempty"`
			ConnectHost    string          `json:"connectHost,omitempty"`
			Peer           string          `json:"peer,omitempty"`
			Peers          []string        `json:"peers,omitempty"`
			ExtraExits     []extraExitView `json:"extraExits,omitempty"`
			SharedWith     []string        `json:"sharedWith,omitempty"`
			PendingInstall bool            `json:"pendingInstall"`
			Migration      *migrationView  `json:"migration,omitempty"`
			AccessVersion  string          `json:"accessVersion,omitempty"`
			AccessOverride bool            `json:"accessOverride,omitempty"`
			Probe          probe           `json:"probe"`
			managedNode
			Generation string   `json:"generation"`
			Status     observed `json:"status"`
			Online     bool     `json:"online"`
		}
		allowed := c.auth.allowedNodes(sess)
		var owners map[string][]string
		if sess.Admin {
			owners = c.auth.nodeOwners()
		}
		rows := []row{}
		usage := map[string]*control.Bytes{}
		portUsage := map[string]map[int]int64{}
		month := control.Month(time.Now())
		for k, b := range c.book.Counters {
			parts := strings.Split(k, "/")
			if len(parts) != 4 || parts[1] != month {
				continue
			}
			exitID := baseExitID(parts[0])
			clientID := parts[2]
			if allowed == nil || (allowed[exitID] && allowed[clientID]) {
				if usage[exitID] == nil {
					usage[exitID] = &control.Bytes{}
				}
				usage[exitID].Up += b.Up
				usage[exitID].Down += b.Down
			}
			if clientID != exitID && (allowed == nil || allowed[clientID]) {
				if usage[clientID] == nil {
					usage[clientID] = &control.Bytes{}
				}
				usage[clientID].Up += b.Up
				usage[clientID].Down += b.Down
			}
			if allowed == nil || allowed[parts[2]] {
				if p, pe := strconv.Atoi(parts[3]); pe == nil && p > 0 && p <= 65535 {
					if portUsage[parts[2]] == nil {
						portUsage[parts[2]] = map[int]int64{}
					}
					portUsage[parts[2]][p] += b.Up + b.Down
				}
			}
		}
		for _, n := range c.nodes {
			if allowed != nil && !allowed[n.ID] {
				continue
			}
			generation := digest(n.Secret)
			host, connectHost, peer, pending := "", "", "", false
			var peers []string
			if n.Role == "B" {
				for _, cid := range c.boundClientsLocked(n.ID) {
					if allowed == nil || allowed[cid] {
						peers = append(peers, cid)
					}
				}
				if len(peers) == 1 {
					peer = peers[0]
				}
			}
			if n.Install != nil {
				host = n.Install.Host
				if sess.Admin {
					connectHost = n.Install.ConnectHost
				}
				if n.Role != "B" && (allowed == nil || allowed[n.Install.Peer]) {
					peer = n.Install.Peer
				} else if n.Role == "B" && peer == "" && len(peers) == 0 && (allowed == nil || allowed[n.Install.Peer]) {
					peer = n.Install.Peer
				}
				pending = n.Install.TicketHash != ""
			}
			var migView *migrationView
			if sess.Admin && n.Migration != nil {
				staged := c.liveStaged[n.ID]
				migView = &migrationView{
					Host:           n.Migration.Host,
					ConnectHost:    n.Migration.ConnectHost,
					ClientHosts:    cloneMap(n.Migration.ClientHosts),
					StartedAt:      n.Migration.StartedAt,
					Until:          n.Migration.Until,
					Ready:          n.Migration.Ready,
					ReadyAt:        n.Migration.ReadyAt,
					PendingInstall: n.Migration.TicketHash != "",
					Online:         time.Since(staged.Seen) < 50*time.Second,
					StagedB:        staged.B,
				}
			}
			var extraViews []extraExitView
			if n.Role != "B" && len(n.ExtraExits) > 0 {
				var eids []string
				for eid := range n.ExtraExits {
					eids = append(eids, eid)
				}
				sort.Strings(eids)
				for _, eid := range eids {
					ex := n.ExtraExits[eid]
					ev := extraExitView{ID: eid}
					if b, ok := c.nodes[eid]; ok {
						ev.Region = b.Region
						if sess.Admin && b.Install != nil {
							ev.Host = b.Install.Host
						}
					}
					if sess.Admin {
						ev.ConnectHost = ex.ConnectHost
					}
					extraViews = append(extraViews, ev)
				}
			}
			n.Secret = ""
			n.Install = nil
			n.Upstream = nil
			n.ExtraExits = nil
			n.Migration = nil
			n.RevokedStatic = nil
			n.RetireSecret = ""
			n.RetireUntil = time.Time{}
			n.RetireIncarn = 0
			accessVer := ""
			accessOverride := false
			if sess.Admin && n.Role != "B" {
				eff := c.effectiveAccessLocked(n.ID)
				accessVer = eff.Version
				_, accessOverride = c.access.Nodes[n.ID]
			}
			s := c.live[n.ID]
			if !sess.Admin {
				s.B = ""
				s.Version = ""
			}
			rows = append(rows, row{Usage: usage[n.ID], PortUsage: portUsage[n.ID], Host: host, ConnectHost: connectHost, Peer: peer, Peers: peers, ExtraExits: extraViews, SharedWith: owners[n.ID], PendingInstall: pending, Migration: migView, AccessVersion: accessVer, AccessOverride: accessOverride, Probe: c.probes[n.ID], managedNode: n, Generation: generation, Status: s, Online: time.Since(s.Seen) < 50*time.Second})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
		jsonOut(w, rows)
	case r.URL.Path == "/api/nodes" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		var in struct{ ID, Region, Role string }
		if readBody(w, r, &in) != nil || !control.NodeID.MatchString(in.ID) || (in.Role != "" && in.Role != "A" && in.Role != "B") || utf8.RuneCountInString(strings.TrimSpace(in.Region)) > 80 {
			http.Error(w, "节点标识须为 1–64 位字母、数字、下划线或短横线，区域名称最多 80 字", 400)
			return
		}
		in.Region = strings.TrimSpace(in.Region)
		if _, ok := c.nodes[in.ID]; ok {
			http.Error(w, "节点标识已存在", 409)
			return
		}
		key, e := nonce()
		if e != nil {
			http.Error(w, "随机密钥生成失败", 500)
			return
		}
		if e = c.commit(managedNode{Role: in.Role, ID: in.ID, Region: in.Region, Secret: digest(key)}, "已创建，等待 A 首次连接"); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		jsonOut(w, map[string]string{"token": key})
	case r.URL.Path == "/api/nodes/delete" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		var in struct{ ID, Generation, Base string }
		if e := readBody(w, r, &in); e != nil {
			http.Error(w, "请求格式错误", 400)
			return
		}
		n, ok := c.nodes[in.ID]
		if !ok {
			http.NotFound(w, r)
			return
		}
		base := ""
		if n.Desired != nil {
			base = n.Desired.Version
		}
		if digest(n.Secret) != in.Generation || base != in.Base {
			http.Error(w, "节点已变更，请刷新后重试", 409)
			return
		}
		var peerBackup *managedNode
		peerID := ""
		if n.Role != "B" && n.Install != nil && n.Install.Peer != "" {
			if bNode, exists := c.nodes[n.Install.Peer]; exists && bNode.Role == "B" {
				copied := bNode
				peerBackup = &copied
				peerID = bNode.ID
				if !slices.Contains(bNode.RevokedStatic, n.ID) {
					bNode.RevokedStatic = append(bNode.RevokedStatic, n.ID)
				}
				c.nodes[bNode.ID] = bNode
			}
		}
		extraBackups := map[string]managedNode{}
		if n.Role == "B" {
			for cid, cn := range c.nodes {
				if cn.Role != "B" && len(cn.ExtraExits) > 0 {
					if _, has := cn.ExtraExits[in.ID]; has {
						extraBackups[cid] = cn
						nextExtra := map[string]extraExit{}
						for k, v := range cn.ExtraExits {
							if k != in.ID {
								nextExtra[k] = v
							}
						}
						if len(nextExtra) == 0 {
							nextExtra = nil
						}
						cn.ExtraExits = nextExtra
						c.nodes[cid] = cn
					}
				}
			}
		}
		delete(c.nodes, in.ID)
		if e := control.SaveJSON(c.path, c.nodes); e != nil {
			c.nodes[in.ID] = n
			if peerBackup != nil {
				c.nodes[peerID] = *peerBackup
			}
			for cid, prev := range extraBackups {
				c.nodes[cid] = prev
			}
			http.Error(w, e.Error(), 500)
			return
		}
		delete(c.live, in.ID)
		delete(c.liveStaged, in.ID)
		delete(c.probes, in.ID)
		if _, hasOv := c.access.Nodes[in.ID]; hasOv {
			delete(c.access.Nodes, in.ID)
			_ = control.SaveJSON(c.path+".access", c.access)
		}
		_ = c.auth.removeNode(in.ID)
		jsonOut(w, struct{}{})
	case r.URL.Path == "/api/rules/batch" && r.Method == "POST":
		if !requireAdmin() {
			return
		}
		c.batchRules(w, r)
	case r.URL.Path == "/api/publish" && r.Method == "POST":
		var in struct {
			ID, Base string
			Plan     plan
		}
		if e := readBody(w, r, &in); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		if !c.auth.canAccess(sess, in.ID) {
			http.Error(w, "无权操作该节点", 403)
			return
		}
		n, ok := c.nodes[in.ID]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if n.Desired == nil || n.Desired.Version != in.Base {
			http.Error(w, "配置已变更或 A 尚未接入，请重新载入", 409)
			return
		}
		if !sess.Admin && (in.Plan.IP != n.Desired.Plan.IP || in.Plan.Ports != n.Desired.Plan.Ports) {
			http.Error(w, "仅管理员可修改节点 UDP 设置", 403)
			return
		}
		for i := range in.Plan.Rules {
			ex := strings.TrimSpace(in.Plan.Rules[i].Exit)
			if ex != "" && n.Install != nil && ex == n.Install.Peer {
				ex = ""
			}
			in.Plan.Rules[i].Exit = ex
			if ex != "" {
				if _, ok := n.ExtraExits[ex]; !ok {
					http.Error(w, fmt.Sprintf("端口 %d 指定的出口 %s 未绑定到此入口节点", in.Plan.Rules[i].Port, ex), 400)
					return
				}
			}
		}
		if e := in.Plan.Validate(); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		if !c.live[n.ID].PortPolicy && needsPolicy(in.Plan) {
			http.Error(w, "请等待支持端口策略的 A 上报后再发布", 409)
			return
		}
		if !c.live[n.ID].TrafficPolicy && needsTrafficPolicy(in.Plan) {
			http.Error(w, "请先将入口节点 A 更新至支持流量限额与限速的版本后再发布", 409)
			return
		}
		if !c.live[n.ID].MultiExitPolicy && needsMultiExit(in.Plan) {
			http.Error(w, "请先将入口节点 A 更新至支持多出口的版本（v1.7.0+）后再发布", 409)
			return
		}
		v, e := nonce()
		if e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		n.Desired = &revision{Version: v, Plan: in.Plan}
		msg := "已发布 " + shortID(v) + "，等待 A 应用"
		if !sess.Admin {
			msg = "已发布 " + shortID(v) + "（用户 " + sess.Username + "），等待 A 应用"
		}
		if e = c.commit(n, msg); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		jsonOut(w, n.Desired)
	default:
		http.NotFound(w, r)
	}
}
func (c *center) sync(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[r.Header.Get("X-Node-ID")]
	token, has := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || n.Role == "B" || !has {
		http.Error(w, "无效的节点凭据", 401)
		return
	}
	tokenHash := digest(token)
	isActive := subtle.ConstantTimeCompare([]byte(n.Secret), []byte(tokenHash)) == 1
	isStaged := !isActive && n.Migration != nil && n.Migration.Secret != "" && subtle.ConstantTimeCompare([]byte(n.Migration.Secret), []byte(tokenHash)) == 1
	if !isActive && !isStaged {
		http.Error(w, "无效的节点凭据", 401)
		return
	}
	var h heartbeat
	if e := readBodyLimit(w, r, &h, 4<<20); e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	if len(h.Error) > 2048 || len(h.B) > 512 || len(h.Exhausted) > 2048 || len(h.UpstreamError) > 2048 || len(h.AccessError) > 2048 || len(h.ExitsError) > 2048 {
		http.Error(w, "状态过长", 400)
		return
	}
	now := time.Now()
	month := control.Month(now)
	portUsage := c.nodePortUsageLocked(n.ID, month)
	policyVer, _ := strconv.Atoi(r.Header.Get("X-Port-Policy"))
	nodeVer := sanitizeNodeVersion(r.Header.Get("X-Node-Version"))
	if isStaged {
		mig := *n.Migration
		if !mig.Ready || mig.TicketHash != "" {
			mig.Ready = true
			if mig.ReadyAt.IsZero() {
				mig.ReadyAt = now.UTC()
			}
			mig.TicketHash = ""
			mig.NodeKey = ""
			n.Migration = &mig
			if e := c.commit(n, "迁移目标新机器已上线就绪（"+mig.Host+"）"); e != nil {
				http.Error(w, "save failed", 500)
				return
			}
		}
		h.Initial = nil
		c.liveStaged[n.ID] = observed{
			heartbeat:       h,
			Seen:            now.UTC(),
			PortPolicy:      policyVer >= 1,
			TrafficPolicy:   policyVer >= 2,
			UpstreamPolicy:  policyVer >= 3,
			AccessPolicy:    policyVer >= 4,
			MultiExitPolicy: policyVer >= 5,
			Version:         nodeVer,
		}
		resp := map[string]any{}
		if policyVer >= 2 {
			resp["month"] = month
			if len(portUsage) > 0 {
				resp["usage"] = portUsage
			}
		}
		if policyVer >= 4 {
			eff := c.effectiveAccessLocked(n.ID)
			if eff.Version != h.AccessApplied {
				resp["access"] = eff
			}
		}
		if policyVer >= 5 {
			exitsRev := c.effectiveExitsLocked(n.ID, true)
			if exitsRev.Version != h.ExitsApplied {
				resp["exits"] = exitsRev
			}
		}
		if n.Desired != nil {
			staged := *n.Desired
			staged.Version = "mig-" + staged.Version
			oldHost := ""
			if n.Install != nil {
				oldHost = n.Install.Host
			}
			if staged.Plan.IP == "" || staged.Plan.IP == oldHost {
				staged.Plan.IP = mig.Host
			}
			if staged.Version != h.Applied {
				resp["desired"] = staged
			}
		}
		jsonOut(w, resp)
		return
	}
	if n.Desired == nil {
		if h.Initial == nil {
			jsonOut(w, map[string]bool{"bootstrap": true})
			return
		}
		if e := h.Initial.Validate(); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		v, e := nonce()
		if e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		n.Desired = &revision{Version: v, Plan: *h.Initial}
		if e = c.commit(n, "已导入 A 现有映射 "+shortID(v)); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
	}
	for _, rule := range n.Desired.Plan.Rules {
		if !rule.Restricted(now) && !rule.QuotaExceeded(portUsage[rule.Port]) && !slices.Contains(h.Exhausted, rule.Port) {
			c.scheduleProbe(n, r, rule.Port)
			break
		}
	}
	if e := c.finishInstall(c.nodes[n.ID]); e != nil {
		http.Error(w, "save failed", 500)
		return
	}
	n = c.nodes[n.ID]
	h.Initial = nil
	prev := c.live[n.ID]
	if h.Tried == n.Desired.Version && (prev.Tried != h.Tried || prev.Error != h.Error) {
		msg := "已生效 " + shortID(h.Tried)
		if h.Error != "" {
			msg = "应用失败 " + shortID(h.Tried) + "：" + h.Error
		}
		if e := c.commit(c.nodes[n.ID], msg); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		n = c.nodes[n.ID]
	}
	if n.Upstream != nil && h.UpstreamApplied == n.Upstream.Version && prev.UpstreamApplied != h.UpstreamApplied {
		if e := c.commit(c.nodes[n.ID], "出口已切换至 "+h.B); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		n = c.nodes[n.ID]
	} else if h.UpstreamError != "" && prev.UpstreamError != h.UpstreamError {
		if e := c.commit(c.nodes[n.ID], "切换出口失败："+h.UpstreamError); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		n = c.nodes[n.ID]
	}
	c.live[n.ID] = observed{
		heartbeat:       h,
		Seen:            now.UTC(),
		PortPolicy:      policyVer >= 1,
		TrafficPolicy:   policyVer >= 2,
		UpstreamPolicy:  policyVer >= 3,
		AccessPolicy:    policyVer >= 4,
		MultiExitPolicy: policyVer >= 5,
		Version:         nodeVer,
	}
	resp := map[string]any{}
	if policyVer >= 2 {
		resp["month"] = month
		if len(portUsage) > 0 {
			resp["usage"] = portUsage
		}
	}
	if policyVer >= 3 && n.Upstream != nil && n.Upstream.Version != h.UpstreamApplied {
		resp["upstream"] = n.Upstream
	}
	if policyVer >= 4 {
		eff := c.effectiveAccessLocked(n.ID)
		if eff.Version != h.AccessApplied {
			resp["access"] = eff
		}
	}
	if policyVer >= 5 {
		exitsRev := c.effectiveExitsLocked(n.ID, false)
		if exitsRev.Version != h.ExitsApplied {
			resp["exits"] = exitsRev
		}
	}
	if needsPolicy(n.Desired.Plan) && !c.live[n.ID].PortPolicy {
		// Old agents ignore policy fields. Send only unrestricted rules, and
		// withhold scheduled rules until this agent supports local expiry.
		safe := *n.Desired
		safe.Version = "compat-" + safe.Version
		safe.Plan.Rules = nil
		for _, rule := range n.Desired.Plan.Rules {
			if !rule.Disabled && rule.ExpiresAt == nil && !rule.QuotaExceeded(portUsage[rule.Port]) {
				safe.Plan.Rules = append(safe.Plan.Rules, rule)
			}
		}
		if safe.Version != h.Applied {
			resp["desired"] = safe
		}
		jsonOut(w, resp)
		return
	}
	if needsTrafficPolicy(n.Desired.Plan) && !c.live[n.ID].TrafficPolicy {
		// Level-1 agents enforce Disabled/ExpiresAt but ignore QuotaBytes/RateBps;
		// withhold rules already over monthly quota until upgraded.
		safe := *n.Desired
		safe.Version = "compat2-" + safe.Version
		safe.Plan.Rules = nil
		for _, rule := range n.Desired.Plan.Rules {
			if !rule.QuotaExceeded(portUsage[rule.Port]) {
				safe.Plan.Rules = append(safe.Plan.Rules, rule)
			}
		}
		if safe.Version != h.Applied {
			resp["desired"] = safe
		}
		jsonOut(w, resp)
		return
	}
	if needsMultiExit(n.Desired.Plan) && !c.live[n.ID].MultiExitPolicy {
		safe := *n.Desired
		safe.Version = "compat3-" + safe.Version
		safe.Plan.Rules = nil
		for _, rule := range n.Desired.Plan.Rules {
			if rule.Exit == "" {
				safe.Plan.Rules = append(safe.Plan.Rules, rule)
			}
		}
		if safe.Version != h.Applied {
			resp["desired"] = safe
		}
		jsonOut(w, resp)
		return
	}
	if n.Desired.Version != h.Applied {
		resp["desired"] = n.Desired
	}
	jsonOut(w, resp)
}
func needsMultiExit(p plan) bool {
	for _, rule := range p.Rules {
		if rule.Exit != "" {
			return true
		}
	}
	return false
}
func needsPolicy(p plan) bool {
	for _, rule := range p.Rules {
		if rule.Disabled || rule.ExpiresAt != nil {
			return true
		}
	}
	return false
}
func needsTrafficPolicy(p plan) bool {
	for _, rule := range p.Rules {
		if rule.QuotaBytes > 0 || rule.RateBps > 0 {
			return true
		}
	}
	return false
}
func (c *center) nodePortUsageLocked(nodeID, month string) map[int]int64 {
	out := map[int]int64{}
	for k, b := range c.book.Counters {
		parts := strings.Split(k, "/")
		if len(parts) != 4 || parts[1] != month || parts[2] != nodeID {
			continue
		}
		if p, pe := strconv.Atoi(parts[3]); pe == nil && p > 0 && p <= 65535 {
			out[p] += b.Up + b.Down
		}
	}
	return out
}

func New(path, password string) (http.Handler, error) {
	ledger, err := loadBook(path + ".billing")
	if err != nil {
		return nil, err
	}
	access, err := loadAccess(path + ".access")
	if err != nil {
		return nil, err
	}
	auth, e := openSessions(path+".admin", password)
	if e != nil {
		return nil, e
	}
	c := &center{book: ledger, access: access, probes: map[string]probe{}, path: path, auth: auth, nodes: map[string]managedNode{}, live: map[string]observed{}, liveStaged: map[string]observed{}}
	b, e := os.ReadFile(path)
	if e == nil {
		if e = json.Unmarshal(b, &c.nodes); e != nil {
			return nil, e
		}
		if c.nodes == nil {
			return nil, fmt.Errorf("invalid state file")
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	return c, nil
}
func Run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("center", flag.ContinueOnError)
	addr := fs.String("listen", "127.0.0.1:8088", "HTTP(S) listen address")
	path := fs.String("state", "center-state.json", "state file")
	cert := fs.String("cert", "", "HTTPS certificate")
	key := fs.String("key", "", "HTTPS private key")
	if e := fs.Parse(args); e != nil {
		return e
	}
	pw := os.Getenv("STEST_CENTER_PASSWORD")
	if pw == "" {
		pw = os.Getenv("SOCKS_CENTER_PASSWORD")
	}
	host, _, e := net.SplitHostPort(*addr)
	if e != nil {
		return e
	}
	if (*key == "") != (*cert == "") {
		return errors.New("必须同时指定 -cert 和 -key")
	}
	if *cert == "" && !net.ParseIP(host).IsLoopback() {
		return errors.New("非回环监听需要 HTTPS 证书")
	}
	c, e := New(*path, pw)
	if e != nil {
		return e
	}
	if e = c.(*center).setupInstall(os.Getenv("STEST_PUBLIC_URL"), *cert); e != nil {
		return e
	}
	s := &http.Server{Addr: *addr, Handler: c, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	go func() { <-ctx.Done(); s.Close() }()
	log.Printf("center listening on %s", *addr)
	if *cert != "" {
		e = s.ListenAndServeTLS(*cert, *key)
	} else {
		e = s.ListenAndServe()
	}
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
