package center

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"regexp"
	"stest-relay/internal/control"
	"strings"
)

var nodeVersionRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?$`)

func sanitizeNodeVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if nodeVersionRe.MatchString(s) && len(s) <= 32 {
		return s
	}
	return ""
}

type accessStore struct {
	Global control.AccessPolicy            `json:"global"`
	Nodes  map[string]control.AccessPolicy `json:"nodes,omitempty"`
}

func loadAccess(path string) (accessStore, error) {
	st := accessStore{
		Global: control.AccessPolicy{Mode: "off"},
		Nodes:  map[string]control.AccessPolicy{},
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err = json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	st.Global = st.Global.Normalize()
	if st.Nodes == nil {
		st.Nodes = map[string]control.AccessPolicy{}
	} else {
		for k, v := range st.Nodes {
			st.Nodes[k] = v.Normalize()
		}
	}
	return st, nil
}

func (c *center) effectiveAccessLocked(nodeID string) control.AccessRevision {
	p := c.access.Global
	if ov, ok := c.access.Nodes[nodeID]; ok {
		p = ov
	}
	p = p.Normalize()
	return control.AccessRevision{
		Version: p.Digest(),
		Policy:  p,
	}
}

func (c *center) accessViewLocked() map[string]any {
	global := c.access.Global.Normalize()
	nodes := map[string]control.AccessPolicy{}
	nodeVersions := map[string]string{}
	for id, p := range c.access.Nodes {
		norm := p.Normalize()
		nodes[id] = norm
		nodeVersions[id] = norm.Digest()
	}
	return map[string]any{
		"global":        global,
		"globalVersion": global.Digest(),
		"nodes":         nodes,
		"nodeVersions":  nodeVersions,
	}
}

func (c *center) getAccess(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, c.accessViewLocked())
}

func (c *center) saveAccess(w http.ResponseWriter, r *http.Request) {
	var in struct {
		NodeID  string               `json:"nodeId"`
		Inherit bool                 `json:"inherit"`
		Policy  control.AccessPolicy `json:"policy"`
	}
	if readBody(w, r, &in) != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	target := strings.TrimSpace(in.NodeID)
	if target == "global" {
		target = ""
	}
	next := accessStore{
		Global: c.access.Global,
		Nodes:  maps.Clone(c.access.Nodes),
	}
	if next.Nodes == nil {
		next.Nodes = map[string]control.AccessPolicy{}
	}
	if target != "" {
		n, ok := c.nodes[target]
		if !ok || n.Role == "B" {
			http.Error(w, "仅可为入口节点配置独立访问控制策略", 400)
			return
		}
		if in.Inherit {
			delete(next.Nodes, target)
			if err := control.SaveJSON(c.path+".access", next); err != nil {
				http.Error(w, "保存失败", 500)
				return
			}
			c.access = next
			_ = c.commit(n, "访问控制已恢复跟随全局策略")
			jsonOut(w, c.accessViewLocked())
			return
		}
	}
	if err := in.Policy.Validate(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	norm := in.Policy.Normalize()
	if target == "" {
		next.Global = norm
	} else {
		next.Nodes[target] = norm
	}
	if err := control.SaveJSON(c.path+".access", next); err != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	c.access = next
	if target != "" {
		n := c.nodes[target]
		_ = c.commit(n, fmt.Sprintf("已更新独立访问控制策略（%s）", norm.Mode))
	}
	jsonOut(w, c.accessViewLocked())
}
