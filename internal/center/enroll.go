package center

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"stest-relay/install"
	"stest-relay/internal/control"
	"strings"
	"time"
	"unicode/utf8"
)

func (c *center) installerReady(w http.ResponseWriter) bool {
	if c.bootstrapURL == "" || !install.Ready() {
		http.Error(w, "中心缺少节点安装包或未配置 STEST_PUBLIC_URL，请使用内置安装包的中心版本", 503)
		return false
	}
	return true
}

func (c *center) installCommand(role, id, key string) string {
	return fmt.Sprintf(`bash -c 's=$(curl -kfsS --retry 3 --pinnedpubkey "$3" "$2/install/files/node.sh") && exec bash -s -- "$@" <<< "$s"' stest %s '%s' '%s' '%s' '%s'`, role, c.bootstrapURL, c.pin, id, key)
}

func (c *center) boundClientsLocked(serverID string) []string {
	var out []string
	for id, n := range c.nodes {
		if n.Role == "B" {
			continue
		}
		if (n.Install != nil && n.Install.Peer == serverID) || (n.ExtraExits != nil && n.ExtraExits[serverID].TunnelToken != "") {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func (c *center) effectiveExitsLocked(nodeID string, staged bool) control.ExitsRevision {
	a, ok := c.nodes[nodeID]
	if !ok || a.Role == "B" {
		return control.ExitsRevision{}
	}
	var ids []string
	for exitID := range a.ExtraExits {
		ids = append(ids, exitID)
	}
	sort.Strings(ids)
	routes := make([]control.ExitRoute, 0, len(ids))
	for _, exitID := range ids {
		ex := a.ExtraExits[exitID]
		b, exists := c.nodes[exitID]
		if !exists || b.Role != "B" || b.Install == nil || b.Install.Certificate == "" {
			continue
		}
		host := b.Install.Host
		if ex.ConnectHost != "" {
			host = ex.ConnectHost
		}
		tok := ex.TunnelToken
		if staged && a.Migration != nil && a.Migration.ExtraTokens[exitID] != "" {
			tok = a.Migration.ExtraTokens[exitID]
		}
		if tok == "" {
			continue
		}
		routes = append(routes, control.ExitRoute{
			ID:          exitID,
			Host:        host,
			Port:        c.serverPortLocked(exitID),
			Token:       tok,
			Certificate: b.Install.Certificate,
		})
	}
	raw, _ := json.Marshal(routes)
	return control.ExitsRevision{
		Version: digest(string(raw))[:16],
		Exits:   routes,
	}
}

func (c *center) serverPortLocked(serverID string) string {
	if p := c.live[serverID].Port; p > 0 && p <= 65535 {
		return strconv.Itoa(p)
	}
	if p := c.liveStaged[serverID].Port; p > 0 && p <= 65535 {
		return strconv.Itoa(p)
	}
	return "8001"
}

func (c *center) buildExitSyncLocked(serverID string, forMigration bool) control.ExitSyncResponse {
	server, ok := c.nodes[serverID]
	if !ok || server.Role != "B" {
		return control.ExitSyncResponse{}
	}
	var clients []control.ExitClient
	revokedSet := map[string]bool{}
	if forMigration {
		if server.Migration != nil {
			for owner, tok := range server.Migration.ClientTokens {
				if tok != "" {
					clients = append(clients, control.ExitClient{Token: tok, Owner: owner})
				}
			}
		}
	} else {
		for _, owner := range server.RevokedStatic {
			revokedSet[owner] = true
		}
		for _, cid := range c.boundClientsLocked(serverID) {
			a := c.nodes[cid]
			if a.Install != nil && a.Install.Peer == serverID {
				if a.Install.TunnelToken != "" {
					clients = append(clients, control.ExitClient{Token: a.Install.TunnelToken, Owner: cid})
				}
				if a.Install.StaticRevoked {
					revokedSet[cid] = true
				}
				if a.Migration != nil && a.Migration.Tunnel != "" && a.Migration.Tunnel != a.Install.TunnelToken {
					clients = append(clients, control.ExitClient{Token: a.Migration.Tunnel, Owner: cid})
				}
			}
			if ex, ok := a.ExtraExits[serverID]; ok {
				if ex.TunnelToken != "" {
					clients = append(clients, control.ExitClient{Token: ex.TunnelToken, Owner: cid})
				}
				if a.Migration != nil {
					if mt := a.Migration.ExtraTokens[serverID]; mt != "" && mt != ex.TunnelToken {
						clients = append(clients, control.ExitClient{Token: mt, Owner: cid})
					}
				}
			}
		}
	}
	sort.Slice(clients, func(i, j int) bool {
		if clients[i].Owner != clients[j].Owner {
			return clients[i].Owner < clients[j].Owner
		}
		return clients[i].Token < clients[j].Token
	})
	revoked := make([]string, 0, len(revokedSet))
	for owner := range revokedSet {
		revoked = append(revoked, owner)
	}
	sort.Strings(revoked)
	raw, _ := json.Marshal(struct {
		Clients       []control.ExitClient
		RevokedStatic []string
	}{clients, revoked})
	return control.ExitSyncResponse{
		Version:       digest(string(raw))[:16],
		Clients:       clients,
		RevokedStatic: revoked,
	}
}

func (c *center) commitManyLocked(updates map[string]managedNode) error {
	backups := make(map[string]managedNode, len(updates))
	existed := make(map[string]bool, len(updates))
	for id, next := range updates {
		if old, ok := c.nodes[id]; ok {
			backups[id] = old
			existed[id] = true
		}
		c.nodes[id] = next
	}
	if e := control.SaveJSON(c.path, c.nodes); e != nil {
		for id := range updates {
			if existed[id] {
				c.nodes[id] = backups[id]
			} else {
				delete(c.nodes, id)
			}
		}
		return e
	}
	return nil
}

func appendHistory(n *managedNode, msg string) {
	h := append([]entry{{time.Now().UTC(), msg}}, n.History...)
	n.History = h[:min(40, len(h))]
}

func (c *center) renewInstall(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Generation string }
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	n, ok := c.nodes[in.ID]
	if !ok || digest(n.Secret) != in.Generation || n.Install == nil || n.Install.TicketHash == "" {
		http.Error(w, "仅可为原配对中尚未完成安装的节点重新签发命令", 409)
		return
	}
	if !c.installerReady(w) {
		return
	}
	if n.Role != "B" {
		peer, exists := c.nodes[n.Install.Peer]
		if !exists || peer.Role != "B" || peer.Install == nil {
			http.Error(w, "配对关系已变更", 409)
			return
		}
	} else if n.Install.Peer != "" {
		peer, exists := c.nodes[n.Install.Peer]
		if !exists || peer.Install == nil || peer.Install.Peer != n.ID {
			http.Error(w, "配对关系已变更", 409)
			return
		}
	}
	key, err := nonce()
	if err != nil {
		http.Error(w, "生成凭据失败", 500)
		return
	}
	en := *n.Install
	en.TicketHash = digest(key)
	en.Until = time.Now().UTC().Add(2 * time.Hour)
	n.Install = &en
	if c.commit(n, "已重新签发安装命令") != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	role := "client"
	if n.Role == "B" {
		role = "server"
	}
	jsonOut(w, map[string]string{role: c.installCommand(role, n.ID, key)})
}

type enrollment struct {
	Peer, Host, ConnectHost, TicketHash, Tunnel, NodeKey, Certificate string
	TunnelToken                                                       string `json:"tunnelToken,omitempty"`
	StaticRevoked                                                     bool   `json:"staticRevoked,omitempty"`
	Until                                                             time.Time
}

type extraExit struct {
	ConnectHost string `json:"connectHost,omitempty"`
	TunnelToken string `json:"tunnelToken"`
}

type migration struct {
	Host           string            `json:"host"`
	ConnectHost    string            `json:"connectHost,omitempty"`
	ClientHosts    map[string]string `json:"clientHosts,omitempty"`
	ClientTokens   map[string]string `json:"clientTokens,omitempty"`
	ExtraTokens    map[string]string `json:"extraTokens,omitempty"`
	BootstrapToken string            `json:"bootstrapToken,omitempty"`
	Secret         string            `json:"secret"`
	TicketHash     string            `json:"ticketHash,omitempty"`
	NodeKey        string            `json:"nodeKey,omitempty"`
	Tunnel         string            `json:"tunnel,omitempty"`
	Certificate    string            `json:"certificate,omitempty"`
	Until          time.Time         `json:"until"`
	StartedAt      time.Time         `json:"startedAt"`
	Ready          bool              `json:"ready"`
	ReadyAt        time.Time         `json:"readyAt,omitempty"`
}

func (c *center) pair(w http.ResponseWriter, r *http.Request) {
	var p struct{ Client, Server, ClientIP, ServerIP, ConnectIP string }
	if readBody(w, r, &p) != nil || !control.NodeID.MatchString(p.Client) || !control.NodeID.MatchString(p.Server) || p.Client == p.Server || !ipv4(p.ClientIP) || !ipv4(p.ServerIP) || p.ClientIP == p.ServerIP {
		http.Error(w, "需要不同的节点标识和 IPv4 地址", 400)
		return
	}
	p.ConnectIP = strings.TrimSpace(p.ConnectIP)
	if p.ConnectIP != "" && (!ipv4(p.ConnectIP) || p.ConnectIP == p.ClientIP) {
		http.Error(w, "连接出口地址须为有效的 IPv4 地址且不能与 client 相同", 400)
		return
	}
	if p.ConnectIP == p.ServerIP {
		p.ConnectIP = ""
	}
	if c.nodes[p.Client].ID != "" || c.nodes[p.Server].ID != "" {
		http.Error(w, "节点标识已使用", 409)
		return
	}
	if !c.installerReady(w) {
		return
	}
	values := [5]string{}
	for i := range values {
		k, e := nonce()
		if e != nil {
			http.Error(w, "生成安装密钥失败", 500)
			return
		}
		values[i] = k
	}
	cmds := map[string]string{}
	until := time.Now().UTC().Add(2 * time.Hour)
	for i, role := range []string{"server", "client"} {
		id, peer, address, typ := p.Server, p.Client, p.ServerIP, "B"
		connectHost, tunnelToken := "", ""
		if i == 1 {
			id, peer, address, typ = p.Client, p.Server, p.ClientIP, "A"
			connectHost = p.ConnectIP
			tunnelToken = values[2]
		}
		key := values[i]
		n := managedNode{
			ID:     id,
			Role:   typ,
			Secret: digest(values[3+i]),
			Install: &enrollment{
				Peer:        peer,
				Host:        address,
				ConnectHost: connectHost,
				TicketHash:  digest(key),
				NodeKey:     values[3+i],
				Until:       until,
				Tunnel:      values[2],
				TunnelToken: tunnelToken,
			},
			History: []entry{{time.Now().UTC(), "已登记，等待安装"}},
		}
		c.nodes[id] = n
		cmds[role] = c.installCommand(role, id, key)
	}
	if e := control.SaveJSON(c.path, c.nodes); e != nil {
		delete(c.nodes, p.Client)
		delete(c.nodes, p.Server)
		http.Error(w, "保存失败", 500)
		return
	}
	jsonOut(w, cmds)
}

func (c *center) attachClient(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Server    string `json:"server"`
		Client    string `json:"client"`
		ClientIP  string `json:"clientIP"`
		ConnectIP string `json:"connectIP"`
		Region    string `json:"region"`
	}
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	in.Server = strings.TrimSpace(in.Server)
	in.Client = strings.TrimSpace(in.Client)
	in.ClientIP = strings.TrimSpace(in.ClientIP)
	in.ConnectIP = strings.TrimSpace(in.ConnectIP)
	in.Region = strings.TrimSpace(in.Region)
	if !control.NodeID.MatchString(in.Server) || !control.NodeID.MatchString(in.Client) || in.Client == in.Server || !ipv4(in.ClientIP) || utf8.RuneCountInString(in.Region) > 80 {
		http.Error(w, "请提供有效的 server 标识、新 client 标识和公网 IPv4 地址", 400)
		return
	}
	if in.ConnectIP != "" && (!ipv4(in.ConnectIP) || in.ConnectIP == in.ClientIP) {
		http.Error(w, "自定义出口连接地址须为有效的 IPv4 地址且不能与 client 相同", 400)
		return
	}
	server, ok := c.nodes[in.Server]
	if !ok || server.Role != "B" || server.Install == nil || server.Install.Certificate == "" {
		http.Error(w, "请先完成目标出口 server 的安装", 409)
		return
	}
	if in.ClientIP == server.Install.Host {
		http.Error(w, "client IP 不能与 server IP 相同", 400)
		return
	}
	if in.ConnectIP == server.Install.Host {
		in.ConnectIP = ""
	}
	if server.Migration != nil {
		http.Error(w, "目标出口 server 正在迁移中，请先完成或取消迁移", 409)
		return
	}
	if liveB := c.live[server.ID]; !liveB.Seen.IsZero() && !liveB.ExitSync {
		http.Error(w, "目标出口节点 "+server.ID+" 尚未升级到支持多客户端热同步的版本，请先在该 server 上执行 stest update", 409)
		return
	}
	if _, exists := c.nodes[in.Client]; exists {
		http.Error(w, "节点标识已使用", 409)
		return
	}
	if !c.installerReady(w) {
		return
	}
	ticket, e1 := nonce()
	nodeKey, e2 := nonce()
	tunnelTok, e3 := nonce()
	if e1 != nil || e2 != nil || e3 != nil {
		http.Error(w, "生成安装密钥失败", 500)
		return
	}
	now := time.Now().UTC()
	until := now.Add(2 * time.Hour)
	clientNode := managedNode{
		ID:     in.Client,
		Role:   "A",
		Region: in.Region,
		Secret: digest(nodeKey),
		Install: &enrollment{
			Peer:        server.ID,
			Host:        in.ClientIP,
			ConnectHost: in.ConnectIP,
			TicketHash:  digest(ticket),
			Tunnel:      tunnelTok,
			TunnelToken: tunnelTok,
			NodeKey:     nodeKey,
			Until:       until,
		},
		History: []entry{{now, "已接入出口 " + server.ID + "，等待安装"}},
	}
	updates := map[string]managedNode{in.Client: clientNode}
	if slices.Contains(server.RevokedStatic, in.Client) {
		filtered := make([]string, 0, len(server.RevokedStatic))
		for _, id := range server.RevokedStatic {
			if id != in.Client {
				filtered = append(filtered, id)
			}
		}
		server.RevokedStatic = filtered
	}
	msg := "已挂载入口节点 " + in.Client
	if in.ConnectIP != "" {
		msg += "（通过 " + in.ConnectIP + " 接入）"
	}
	appendHistory(&server, msg)
	updates[server.ID] = server
	if e := c.commitManyLocked(updates); e != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	jsonOut(w, map[string]string{"client": c.installCommand("client", in.Client, ticket)})
}

func (c *center) switchUpstream(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID         string `json:"id"`
		Generation string `json:"generation"`
		Server     string `json:"server"`
		ConnectIP  string `json:"connectIP"`
	}
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	in.Server = strings.TrimSpace(in.Server)
	in.ConnectIP = strings.TrimSpace(in.ConnectIP)
	a, ok := c.nodes[in.ID]
	if !ok || a.Role == "B" || digest(a.Secret) != in.Generation || a.Install == nil || a.Install.TicketHash != "" {
		http.Error(w, "节点已变更或尚未完成安装，请刷新后重试", 409)
		return
	}
	if a.Migration != nil {
		http.Error(w, "该入口节点正在迁移中，请先完成或取消迁移", 409)
		return
	}
	if in.Server == "" {
		in.Server = a.Install.Peer
	}
	targetB, ok := c.nodes[in.Server]
	if !ok || targetB.Role != "B" || targetB.Install == nil || targetB.Install.Certificate == "" {
		http.Error(w, "目标出口 server 不存在或尚未完成安装", 409)
		return
	}
	if targetB.Migration != nil {
		http.Error(w, "目标出口 server 正在迁移中，请先完成或取消迁移", 409)
		return
	}
	if in.ConnectIP != "" && (!ipv4(in.ConnectIP) || in.ConnectIP == a.Install.Host) {
		http.Error(w, "自定义连接地址须为有效的 IPv4 地址且不能与入口节点相同", 400)
		return
	}
	if in.ConnectIP == targetB.Install.Host {
		in.ConnectIP = ""
	}
	if liveA := c.live[a.ID]; !liveA.Seen.IsZero() && !liveA.UpstreamPolicy {
		http.Error(w, "入口节点 "+a.ID+" 尚未升级到支持动态切换出口的版本，请先执行 stest update", 409)
		return
	}
	if liveB := c.live[targetB.ID]; !liveB.Seen.IsZero() && !liveB.ExitSync {
		http.Error(w, "目标出口节点 "+targetB.ID+" 尚未升级到支持多客户端热同步的版本，请先执行 stest update", 409)
		return
	}
	oldPeer := a.Install.Peer
	if _, isExtra := a.ExtraExits[targetB.ID]; isExtra {
		http.Error(w, "出口 "+targetB.ID+" 已在附加出口列表中，请先解绑后再设为主出口", 409)
		return
	}
	if oldPeer == targetB.ID && a.Install.ConnectHost == in.ConnectIP {
		jsonOut(w, struct{}{})
		return
	}
	tok := a.Install.TunnelToken
	if tok == "" || oldPeer != targetB.ID {
		var err error
		tok, err = nonce()
		if err != nil {
			http.Error(w, "生成隧道密钥失败", 500)
			return
		}
	}
	ver, err := nonce()
	if err != nil {
		http.Error(w, "生成版本号失败", 500)
		return
	}
	connectHost := targetB.Install.Host
	if in.ConnectIP != "" {
		connectHost = in.ConnectIP
	}
	en := *a.Install
	en.Peer = targetB.ID
	en.ConnectHost = in.ConnectIP
	en.TunnelToken = tok
	en.StaticRevoked = true
	a.Install = &en
	a.Upstream = &control.Upstream{
		Version:     ver,
		Host:        connectHost,
		Port:        c.serverPortLocked(targetB.ID),
		Token:       tok,
		Certificate: targetB.Install.Certificate,
	}
	appendHistory(&a, "已切换出口至 "+targetB.ID+"（"+connectHost+"），等待 A 应用")
	updates := map[string]managedNode{a.ID: a}
	if oldPeer != "" && oldPeer != targetB.ID {
		if oldB, exists := c.nodes[oldPeer]; exists && oldB.Role == "B" {
			if !slices.Contains(oldB.RevokedStatic, a.ID) {
				oldB.RevokedStatic = append(oldB.RevokedStatic, a.ID)
			}
			appendHistory(&oldB, "入口节点 "+a.ID+" 已切走至 "+targetB.ID)
			updates[oldB.ID] = oldB
		}
	}
	if slices.Contains(targetB.RevokedStatic, a.ID) {
		filtered := make([]string, 0, len(targetB.RevokedStatic))
		for _, id := range targetB.RevokedStatic {
			if id != a.ID {
				filtered = append(filtered, id)
			}
		}
		targetB.RevokedStatic = filtered
	}
	appendHistory(&targetB, "已接入入口节点 "+a.ID+"（"+connectHost+"）")
	updates[targetB.ID] = targetB
	if e := c.commitManyLocked(updates); e != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	jsonOut(w, struct{}{})
}

func (c *center) manageExtraExits(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID         string `json:"id"`
		Generation string `json:"generation"`
		Action     string `json:"action"` // "add" or "remove"
		Server     string `json:"server"`
		ConnectIP  string `json:"connectIP"`
	}
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	in.Server = strings.TrimSpace(in.Server)
	in.ConnectIP = strings.TrimSpace(in.ConnectIP)
	in.Action = strings.ToLower(strings.TrimSpace(in.Action))
	if in.Action != "add" && in.Action != "remove" {
		http.Error(w, "操作类型无效", 400)
		return
	}
	a, ok := c.nodes[in.ID]
	if !ok || a.Role == "B" || digest(a.Secret) != in.Generation || a.Install == nil || a.Install.TicketHash != "" {
		http.Error(w, "节点已变更或尚未完成安装，请刷新后重试", 409)
		return
	}
	if a.Migration != nil {
		http.Error(w, "该入口节点正在迁移中，请先完成或取消迁移", 409)
		return
	}
	if in.Action == "remove" {
		if _, exists := a.ExtraExits[in.Server]; !exists {
			jsonOut(w, struct{}{})
			return
		}
		if a.Desired != nil {
			for _, rule := range a.Desired.Plan.Rules {
				if rule.Exit == in.Server {
					http.Error(w, "仍有转发规则正在使用出口 "+in.Server+"（如端口 "+strconv.Itoa(rule.Port)+"），请先修改或移除相关规则后再解绑", 409)
					return
				}
			}
		}
		nextExtra := maps.Clone(a.ExtraExits)
		delete(nextExtra, in.Server)
		if len(nextExtra) == 0 {
			nextExtra = nil
		}
		a.ExtraExits = nextExtra
		appendHistory(&a, "已解绑附加出口 "+in.Server)
		updates := map[string]managedNode{a.ID: a}
		if b, exists := c.nodes[in.Server]; exists && b.Role == "B" {
			appendHistory(&b, "已解绑入口节点 "+a.ID)
			updates[b.ID] = b
		}
		if e := c.commitManyLocked(updates); e != nil {
			http.Error(w, "保存失败", 500)
			return
		}
		jsonOut(w, struct{}{})
		return
	}
	// action == "add"
	targetB, ok := c.nodes[in.Server]
	if !ok || targetB.Role != "B" || targetB.Install == nil || targetB.Install.Certificate == "" {
		http.Error(w, "目标出口 server 不存在或尚未完成安装", 409)
		return
	}
	if targetB.ID == a.Install.Peer {
		http.Error(w, "出口 "+targetB.ID+" 已经是该入口的默认主出口", 409)
		return
	}
	if targetB.Migration != nil {
		http.Error(w, "目标出口 server 正在迁移中，请先完成或取消迁移", 409)
		return
	}
	if in.ConnectIP != "" && (!ipv4(in.ConnectIP) || in.ConnectIP == a.Install.Host) {
		http.Error(w, "自定义连接地址须为有效的 IPv4 地址且不能与入口节点相同", 400)
		return
	}
	if in.ConnectIP == targetB.Install.Host {
		in.ConnectIP = ""
	}
	if liveA := c.live[a.ID]; !liveA.Seen.IsZero() && !liveA.MultiExitPolicy {
		http.Error(w, "入口节点 "+a.ID+" 尚未升级到支持多出口的版本（v1.7.0+），请先执行 stest update", 409)
		return
	}
	if liveB := c.live[targetB.ID]; !liveB.Seen.IsZero() && !liveB.ExitSync {
		http.Error(w, "目标出口节点 "+targetB.ID+" 尚未升级到支持多客户端热同步的版本，请先执行 stest update", 409)
		return
	}
	nextExtra := maps.Clone(a.ExtraExits)
	if nextExtra == nil {
		nextExtra = map[string]extraExit{}
	}
	tok := nextExtra[targetB.ID].TunnelToken
	if tok == "" {
		var err error
		tok, err = nonce()
		if err != nil {
			http.Error(w, "生成隧道密钥失败", 500)
			return
		}
	}
	nextExtra[targetB.ID] = extraExit{ConnectHost: in.ConnectIP, TunnelToken: tok}
	a.ExtraExits = nextExtra
	connectHost := targetB.Install.Host
	if in.ConnectIP != "" {
		connectHost = in.ConnectIP
	}
	appendHistory(&a, "已绑定附加出口 "+targetB.ID+"（"+connectHost+"）")
	if slices.Contains(targetB.RevokedStatic, a.ID) {
		filtered := make([]string, 0, len(targetB.RevokedStatic))
		for _, id := range targetB.RevokedStatic {
			if id != a.ID {
				filtered = append(filtered, id)
			}
		}
		targetB.RevokedStatic = filtered
	}
	appendHistory(&targetB, "已作为附加出口挂载到入口 "+a.ID+"（"+connectHost+"）")
	updates := map[string]managedNode{a.ID: a, targetB.ID: targetB}
	if e := c.commitManyLocked(updates); e != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	jsonOut(w, struct{}{})
}

func (c *center) startMigration(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID          string            `json:"id"`
		Generation  string            `json:"generation"`
		Host        string            `json:"host"`
		ConnectHost string            `json:"connectHost"`
		ClientHosts map[string]string `json:"clientHosts"`
	}
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	in.Host = strings.TrimSpace(in.Host)
	in.ConnectHost = strings.TrimSpace(in.ConnectHost)
	n, ok := c.nodes[in.ID]
	if !ok || digest(n.Secret) != in.Generation {
		http.Error(w, "节点已变更，请刷新后重试", 409)
		return
	}
	if n.Install == nil {
		http.Error(w, "仅支持迁移通过中心安装接入的节点", 409)
		return
	}
	if n.Install.TicketHash != "" {
		http.Error(w, "节点尚未完成首次安装，请直接使用「安装」命令", 409)
		return
	}
	if n.Migration != nil {
		http.Error(w, "该节点已在迁移中，请先完成切换或取消迁移", 409)
		return
	}
	if !ipv4(in.Host) {
		http.Error(w, "新机器地址须为有效的 IPv4 地址", 400)
		return
	}
	if !c.installerReady(w) {
		return
	}
	ticket, e1 := nonce()
	nodeKey, e2 := nonce()
	if e1 != nil || e2 != nil {
		http.Error(w, "生成迁移凭据失败", 500)
		return
	}
	now := time.Now().UTC()
	until := now.Add(2 * time.Hour)
	if n.Role != "B" {
		server, exists := c.nodes[n.Install.Peer]
		if !exists || server.Role != "B" || server.Install == nil || server.Install.Certificate == "" {
			http.Error(w, "关联的出口 server 不存在或尚未完成安装", 409)
			return
		}
		if server.Migration != nil {
			http.Error(w, "关联的出口 server "+server.ID+" 正在迁移中，请先完成或取消出口迁移", 409)
			return
		}
		if liveB := c.live[server.ID]; !liveB.Seen.IsZero() && !liveB.ExitSync {
			http.Error(w, "关联的出口节点 "+server.ID+" 尚未升级到支持多客户端热同步的版本，请先在 "+server.ID+" 上执行 stest update", 409)
			return
		}
		if in.Host == server.Install.Host {
			http.Error(w, "新入口 IP 不能与出口 server IP 相同", 400)
			return
		}
		if in.ConnectHost != "" && (!ipv4(in.ConnectHost) || in.ConnectHost == in.Host) {
			http.Error(w, "出口连接地址须为有效的 IPv4 地址且不能与新入口相同", 400)
			return
		}
		if in.ConnectHost == server.Install.Host {
			in.ConnectHost = ""
		}
		tunnelTok, err := nonce()
		if err != nil {
			http.Error(w, "生成隧道密钥失败", 500)
			return
		}
		var extraTokens map[string]string
		if len(n.ExtraExits) > 0 {
			extraTokens = make(map[string]string, len(n.ExtraExits))
			for exitID := range n.ExtraExits {
				eb, ok := c.nodes[exitID]
				if !ok || eb.Role != "B" || eb.Install == nil || eb.Install.Certificate == "" {
					continue
				}
				if eb.Migration != nil {
					http.Error(w, "附加出口 "+exitID+" 正在迁移中，请先完成或取消出口迁移", 409)
					return
				}
				if liveEB := c.live[exitID]; !liveEB.Seen.IsZero() && !liveEB.ExitSync {
					http.Error(w, "附加出口 "+exitID+" 尚未升级到支持多客户端热同步的版本，请先执行 stest update", 409)
					return
				}
				etok, err := nonce()
				if err != nil {
					http.Error(w, "生成附加出口隧道密钥失败", 500)
					return
				}
				extraTokens[exitID] = etok
			}
		}
		n.Migration = &migration{
			Host:        in.Host,
			ConnectHost: in.ConnectHost,
			ExtraTokens: extraTokens,
			Secret:      digest(nodeKey),
			TicketHash:  digest(ticket),
			NodeKey:     nodeKey,
			Tunnel:      tunnelTok,
			Until:       until,
			StartedAt:   now,
		}
		if c.commit(n, "已发起迁移至新机器 "+in.Host+"（旧节点保持运行）") != nil {
			http.Error(w, "保存失败", 500)
			return
		}
		jsonOut(w, map[string]string{"client": c.installCommand("client", n.ID, ticket)})
		return
	}
	// Server B migration
	if n.Install.Certificate == "" {
		http.Error(w, "当前出口尚未完成证书注册", 409)
		return
	}
	bound := c.boundClientsLocked(n.ID)
	clientHosts := map[string]string{}
	clientTokens := map[string]string{}
	for _, cid := range bound {
		a := c.nodes[cid]
		if a.Migration != nil {
			http.Error(w, "入口节点 "+cid+" 正在迁移中，请先完成或取消该入口迁移", 409)
			return
		}
		if a.Install != nil && a.Install.TicketHash != "" {
			http.Error(w, "入口节点 "+cid+" 尚未完成首次安装，请先完成安装或删除后再迁移出口", 409)
			return
		}
		if a.Install != nil && a.Install.Host == in.Host {
			http.Error(w, "新出口 IP 不能与入口节点 "+cid+" 的 IP 相同", 400)
			return
		}
		if rawHost, ok := in.ClientHosts[cid]; ok {
			h := strings.TrimSpace(rawHost)
			if h != "" {
				if !ipv4(h) || (a.Install != nil && h == a.Install.Host) {
					http.Error(w, "入口 "+cid+" 的新连接地址无效", 400)
					return
				}
				if h != in.Host {
					clientHosts[cid] = h
				}
			}
		}
		tok, err := nonce()
		if err != nil {
			http.Error(w, "生成隧道密钥失败", 500)
			return
		}
		clientTokens[cid] = tok
	}
	for cid := range in.ClientHosts {
		if !slices.Contains(bound, cid) {
			http.Error(w, "包含未绑定到此出口的入口节点："+cid, 400)
			return
		}
	}
	bootTok, err := nonce()
	if err != nil {
		http.Error(w, "生成引导密钥失败", 500)
		return
	}
	n.Migration = &migration{
		Host:           in.Host,
		ClientHosts:    clientHosts,
		ClientTokens:   clientTokens,
		BootstrapToken: bootTok,
		Secret:         digest(nodeKey),
		TicketHash:     digest(ticket),
		NodeKey:        nodeKey,
		Until:          until,
		StartedAt:      now,
	}
	if c.commit(n, "已发起出口迁移至新机器 "+in.Host+"（旧出口保持运行）") != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	jsonOut(w, map[string]string{"server": c.installCommand("server", n.ID, ticket)})
}

func (c *center) renewMigration(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Generation string }
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	n, ok := c.nodes[in.ID]
	if !ok || digest(n.Secret) != in.Generation || n.Migration == nil || n.Migration.TicketHash == "" {
		http.Error(w, "仅可为尚未上线的新迁移机器重新签发安装命令", 409)
		return
	}
	if !c.installerReady(w) {
		return
	}
	ticket, err := nonce()
	if err != nil {
		http.Error(w, "生成凭据失败", 500)
		return
	}
	mig := *n.Migration
	mig.TicketHash = digest(ticket)
	mig.Until = time.Now().UTC().Add(2 * time.Hour)
	n.Migration = &mig
	if c.commit(n, "已重新签发迁移安装命令") != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	role := "client"
	if n.Role == "B" {
		role = "server"
	}
	jsonOut(w, map[string]string{role: c.installCommand(role, n.ID, ticket)})
}

func (c *center) completeMigration(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Generation string }
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	n, ok := c.nodes[in.ID]
	if !ok || digest(n.Secret) != in.Generation || n.Migration == nil {
		http.Error(w, "节点未处于迁移状态或状态已变更，请刷新后重试", 409)
		return
	}
	mig := *n.Migration
	if !mig.Ready {
		http.Error(w, "新机器尚未完成安装并上线，无法切换", 409)
		return
	}
	if n.Role != "B" {
		oldHost := ""
		if n.Install != nil {
			oldHost = n.Install.Host
		}
		en := *n.Install
		en.Host = mig.Host
		en.ConnectHost = mig.ConnectHost
		en.TunnelToken = mig.Tunnel
		en.StaticRevoked = true
		n.Install = &en
		if len(mig.ExtraTokens) > 0 && len(n.ExtraExits) > 0 {
			nextExtra := maps.Clone(n.ExtraExits)
			for exitID, tok := range mig.ExtraTokens {
				if ex, ok := nextExtra[exitID]; ok && tok != "" {
					ex.TunnelToken = tok
					nextExtra[exitID] = ex
				}
			}
			n.ExtraExits = nextExtra
		}
		n.Secret = mig.Secret
		n.Migration = nil
		if n.Desired != nil && (n.Desired.Plan.IP == "" || n.Desired.Plan.IP == oldHost) && n.Desired.Plan.IP != mig.Host {
			ver, err := nonce()
			if err != nil {
				http.Error(w, "生成版本号失败", 500)
				return
			}
			planCopy := n.Desired.Plan
			planCopy.IP = mig.Host
			n.Desired = &revision{Version: ver, Plan: planCopy}
		}
		if c.commit(n, "已完成迁移至 "+mig.Host+"，旧机器已停用") != nil {
			http.Error(w, "保存失败", 500)
			return
		}
		if staged, ok := c.liveStaged[n.ID]; ok {
			c.live[n.ID] = staged
			delete(c.liveStaged, n.ID)
		}
		delete(c.probes, n.ID)
		jsonOut(w, struct{}{})
		return
	}
	// Server B cutover
	if mig.Certificate == "" {
		http.Error(w, "新出口尚未上传隧道证书", 409)
		return
	}
	bound := c.boundClientsLocked(n.ID)
	var outdated []string
	for _, cid := range bound {
		a := c.nodes[cid]
		liveA := c.live[cid]
		if liveA.Seen.IsZero() {
			continue
		}
		isExtra := a.ExtraExits != nil && a.ExtraExits[n.ID].TunnelToken != ""
		if !liveA.UpstreamPolicy || (isExtra && !liveA.MultiExitPolicy) {
			outdated = append(outdated, cid)
		}
	}
	if len(outdated) > 0 {
		http.Error(w, "以下入口节点尚未升级到支持自动切换出口的版本，请先执行 stest update："+strings.Join(outdated, "、"), 409)
		return
	}
	serverPort := c.serverPortLocked(n.ID)
	if p := c.liveStaged[n.ID].Port; p > 0 && p <= 65535 {
		serverPort = strconv.Itoa(p)
	}
	now := time.Now().UTC()
	updates := map[string]managedNode{}
	for _, cid := range bound {
		a := c.nodes[cid]
		if a.Install == nil {
			continue
		}
		tok := mig.ClientTokens[cid]
		customHost := mig.ClientHosts[cid]
		connectHost := mig.Host
		if customHost != "" {
			connectHost = customHost
		}
		if a.Install.Peer == n.ID {
			if tok == "" {
				tok = a.Install.TunnelToken
			}
			if tok == "" {
				var err error
				tok, err = nonce()
				if err != nil {
					http.Error(w, "生成隧道密钥失败", 500)
					return
				}
			}
			ver, err := nonce()
			if err != nil {
				http.Error(w, "生成版本号失败", 500)
				return
			}
			en := *a.Install
			en.ConnectHost = customHost
			en.TunnelToken = tok
			en.StaticRevoked = true
			a.Install = &en
			a.Upstream = &control.Upstream{
				Version:     ver,
				Host:        connectHost,
				Port:        serverPort,
				Token:       tok,
				Certificate: mig.Certificate,
			}
			appendHistory(&a, "出口 "+n.ID+" 已迁移至 "+connectHost+"，等待自动切换")
		} else if ex, ok := a.ExtraExits[n.ID]; ok {
			if tok == "" {
				tok = ex.TunnelToken
			}
			if tok == "" {
				var err error
				tok, err = nonce()
				if err != nil {
					http.Error(w, "生成隧道密钥失败", 500)
					return
				}
			}
			nextExtra := maps.Clone(a.ExtraExits)
			nextExtra[n.ID] = extraExit{ConnectHost: customHost, TunnelToken: tok}
			a.ExtraExits = nextExtra
			appendHistory(&a, "附加出口 "+n.ID+" 已迁移至 "+connectHost+"，等待自动切换")
		}
		updates[cid] = a
	}
	oldSecret := n.Secret
	oldIncarn := n.Incarnation
	en := *n.Install
	en.Host = mig.Host
	en.Certificate = mig.Certificate
	n.Install = &en
	n.Secret = mig.Secret
	n.RetireSecret = oldSecret
	n.RetireUntil = now.Add(35 * time.Second)
	n.RetireIncarn = oldIncarn
	n.Incarnation++
	n.RevokedStatic = nil
	n.Migration = nil
	appendHistory(&n, "已完成出口迁移至 "+mig.Host+"，旧出口将在 35 秒宽限期后停用")
	updates[n.ID] = n
	if e := c.commitManyLocked(updates); e != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	if staged, ok := c.liveStaged[n.ID]; ok {
		c.live[n.ID] = staged
		delete(c.liveStaged, n.ID)
	}
	delete(c.probes, n.ID)
	jsonOut(w, struct{}{})
}

func (c *center) cancelMigration(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Generation string }
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	n, ok := c.nodes[in.ID]
	if !ok || digest(n.Secret) != in.Generation || n.Migration == nil {
		http.Error(w, "节点未处于迁移状态或状态已变更，请刷新后重试", 409)
		return
	}
	oldTarget := n.Migration.Host
	n.Migration = nil
	if c.commit(n, "已取消迁移（目标 "+oldTarget+"），继续使用原机器") != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	delete(c.liveStaged, n.ID)
	jsonOut(w, struct{}{})
}

func ipv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && ip.String() == s && !ip.IsUnspecified() && !ip.IsMulticast()
}

func (c *center) bootstrap(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Role, Certificate string }
	if readBody(w, r, &in) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.nodes[in.ID]
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || n.Install == nil || key == "" || c.bootstrapURL == "" {
		http.Error(w, "invalid enrollment", 403)
		return
	}
	en := *n.Install
	if r.URL.Path == "/install/certificate" {
		keyHash := digest(key)
		isInitial := n.Role == "B" && subtle.ConstantTimeCompare([]byte(n.Secret), []byte(keyHash)) == 1
		isMig := !isInitial && n.Role == "B" && n.Migration != nil && subtle.ConstantTimeCompare([]byte(n.Migration.Secret), []byte(keyHash)) == 1
		if !isInitial && !isMig {
			http.Error(w, "forbidden", 403)
			return
		}
		block, rest := pem.Decode([]byte(strings.TrimSpace(in.Certificate)))
		if !strings.HasPrefix(strings.TrimSpace(in.Certificate), "-----BEGIN CERTIFICATE-----") || block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			http.Error(w, "invalid certificate", 400)
			return
		}
		targetHost := en.Host
		if isMig {
			targetHost = n.Migration.Host
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || cert.VerifyHostname(targetHost) != nil || time.Now().After(cert.NotAfter) || time.Now().Before(cert.NotBefore) {
			http.Error(w, "certificate address or validity mismatch", 400)
			return
		}
		pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		if isMig {
			mig := *n.Migration
			if mig.Certificate != "" && mig.Certificate != pemText {
				http.Error(w, "certificate already registered", 409)
				return
			}
			if mig.Certificate == "" {
				mig.Certificate = pemText
				if staged := c.liveStaged[n.ID]; staged.ExitSync && time.Since(staged.Seen) < 50*time.Second {
					mig.Ready = true
					if mig.ReadyAt.IsZero() {
						mig.ReadyAt = time.Now().UTC()
					}
					mig.TicketHash = ""
					mig.NodeKey = ""
				}
				n.Migration = &mig
				if c.commit(n, "迁移目标 B 已提交隧道公钥证书（"+mig.Host+"）") != nil {
					http.Error(w, "save failed", 500)
					return
				}
			}
			jsonOut(w, struct{}{})
			return
		}
		if en.Certificate != "" && en.Certificate != pemText {
			http.Error(w, "certificate already registered", 409)
			return
		}
		if en.Certificate == "" {
			en.Certificate = pemText
			n.Install = &en
			if c.commit(n, "B 已提交隧道公钥证书") != nil {
				http.Error(w, "save failed", 500)
				return
			}
		}
		jsonOut(w, struct{}{})
		return
	}
	// /install/redeem: check initial enrollment ticket first, then migration ticket.
	keyHash := digest(key)
	isInitialTicket := en.TicketHash != "" && !time.Now().After(en.Until) && subtle.ConstantTimeCompare([]byte(en.TicketHash), []byte(keyHash)) == 1
	isMigTicket := !isInitialTicket && n.Migration != nil && n.Migration.TicketHash != "" && !time.Now().After(n.Migration.Until) && subtle.ConstantTimeCompare([]byte(n.Migration.TicketHash), []byte(keyHash)) == 1
	if !isInitialTicket && !isMigTicket {
		http.Error(w, "安装凭据无效、已完成或已过期", 403)
		return
	}
	role := "server"
	if n.Role != "B" {
		role = "client"
	}
	if role != in.Role {
		http.Error(w, "wrong role", 400)
		return
	}
	if isMigTicket {
		mig := *n.Migration
		if role == "server" {
			bootTok := mig.BootstrapToken
			if bootTok == "" {
				bootTok = mig.NodeKey
			}
			port := c.serverPortLocked(n.ID)
			cfg := fmt.Sprintf("client.auth.token=%s\nserver.auth.token.list=%s\nserver.port=%s\nserver.cert.path=server.crt\ncenter.url=%s\ncenter.node-id=%s\ncenter.node-token=%s\nserver.key.path=server.key\nserver.monitor.host=127.0.0.1\n",
				bootTok, bootTok, port, c.bootstrapURL, n.ID, mig.NodeKey)
			jsonOut(w, map[string]string{"config": cfg, "certificate": "", "center": c.centerPEM, "ip": mig.Host, "nodeToken": mig.NodeKey})
			return
		}
		server := c.nodes[en.Peer]
		if server.Role != "B" || server.Install == nil || server.Install.Certificate == "" {
			http.Error(w, "请先安装配对的 server", 409)
			return
		}
		connectHost := server.Install.Host
		if mig.ConnectHost != "" {
			connectHost = mig.ConnectHost
		}
		udpPorts := "20000-20127"
		if n.Desired != nil && n.Desired.Plan.Ports != "" {
			udpPorts = n.Desired.Plan.Ports
		}
		port := c.serverPortLocked(server.ID)
		cfg := fmt.Sprintf("client.auth.token=%s\nserver.auth.token.list=%s\nserver.port=%s\nserver.cert.path=server.crt\ncenter.url=%s\ncenter.node-id=%s\ncenter.node-token=%s\nserver.host=%s\nclient.meter.enabled=true\nclient.udp.advertise-ip=%s\nclient.udp.ports=%s\n",
			mig.Tunnel, mig.Tunnel, port, c.bootstrapURL, n.ID, mig.NodeKey, connectHost, mig.Host, udpPorts)
		jsonOut(w, map[string]string{"config": cfg, "certificate": server.Install.Certificate, "center": c.centerPEM, "ip": mig.Host, "nodeToken": mig.NodeKey})
		return
	}
	server := n
	if role == "client" {
		server = c.nodes[en.Peer]
	}
	if server.Install == nil || (role == "client" && (server.Role != "B" || server.Install.Certificate == "")) {
		http.Error(w, "请先安装配对的 server", 409)
		return
	}
	token := en.NodeKey
	port := "8001"
	if role == "client" {
		port = c.serverPortLocked(server.ID)
	}
	cfg := fmt.Sprintf("client.auth.token=%s\nserver.auth.token.list=%s\nserver.port=%s\nserver.cert.path=server.crt\ncenter.url=%s\ncenter.node-id=%s\ncenter.node-token=%s\n", en.Tunnel, en.Tunnel, port, c.bootstrapURL, n.ID, token)
	if role == "server" {
		cfg += fmt.Sprintf("server.key.path=server.key\nserver.meter.owner.%s=%s\nserver.monitor.host=127.0.0.1\n", en.Peer, en.Tunnel)
	} else {
		connectHost := server.Install.Host
		if en.ConnectHost != "" {
			connectHost = en.ConnectHost
		}
		cfg += fmt.Sprintf("server.host=%s\nclient.meter.enabled=true\nclient.udp.advertise-ip=%s\nclient.udp.ports=20000-20127\n", connectHost, en.Host)
	}
	jsonOut(w, map[string]string{"config": cfg, "certificate": server.Install.Certificate, "center": c.centerPEM, "ip": en.Host, "nodeToken": token})
}

func (c *center) finishInstall(n managedNode) error {
	if n.Install == nil || n.Install.TicketHash == "" {
		return nil
	}
	en := *n.Install
	en.TicketHash = ""
	en.Tunnel = ""
	en.NodeKey = ""
	n.Install = &en
	return c.commit(n, "安装完成，安装凭据已失效")
}

func (c *center) setupInstall(origin, certpath string) error {
	if origin == "" {
		return nil
	}
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || !regexp.MustCompile(`^[a-zA-Z0-9.:-]+$`).MatchString(u.Host) {
		return fmt.Errorf("invalid STEST_PUBLIC_URL")
	}
	b, e := os.ReadFile(certpath)
	if e != nil {
		return e
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return fmt.Errorf("invalid center certificate")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return e
	}
	if e = cert.VerifyHostname(u.Hostname()); e != nil {
		return e
	}
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	c.pin = "sha256//" + base64.StdEncoding.EncodeToString(hash[:])
	c.bootstrapURL = origin
	c.centerPEM = string(b)
	return nil
}

func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	if len(m) == 0 {
		return nil
	}
	return maps.Clone(m)
}
