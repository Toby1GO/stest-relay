package center

import (
	"fmt"
	"net/http"
	"sort"
	"stest-relay/internal/control"
	"strings"
	"time"
)

type ruleTarget struct {
	NodeID string `json:"nodeId"`
	Port   int    `json:"port"`
}

type ruleBatchRequest struct {
	Action        string       `json:"action"` // "renew", "enable", "disable", "delete"
	Targets       []ruleTarget `json:"targets"`
	AddDays       int          `json:"addDays,omitempty"`
	FromNow       bool         `json:"fromNow,omitempty"`
	ExpiresAt     *time.Time   `json:"expiresAt,omitempty"`
	ClearExpiry   bool         `json:"clearExpiry,omitempty"`
	EnableOnRenew bool         `json:"enableOnRenew,omitempty"`
}

func (c *center) batchRules(w http.ResponseWriter, r *http.Request) {
	var in ruleBatchRequest
	if e := readBody(w, r, &in); e != nil {
		http.Error(w, "请求格式错误", 400)
		return
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "renew", "enable", "disable", "delete":
	default:
		http.Error(w, "不支持的操作类型", 400)
		return
	}
	if len(in.Targets) == 0 || len(in.Targets) > 2048 {
		http.Error(w, "请选择 1–2048 条目标规则", 400)
		return
	}
	if action == "renew" {
		modes := 0
		if in.ClearExpiry {
			modes++
		}
		if in.ExpiresAt != nil {
			modes++
		}
		if in.AddDays > 0 {
			modes++
		}
		if modes != 1 {
			http.Error(w, "续期必须指定延长天数、具体到期时间或设为长期（三选一）", 400)
			return
		}
		if in.AddDays < 0 || in.AddDays > 3650 {
			http.Error(w, "延长天数须为 1–3650 天", 400)
			return
		}
	}

	byNode := map[string]map[int]bool{}
	var nodeIDs []string
	for _, t := range in.Targets {
		nid := strings.TrimSpace(t.NodeID)
		if nid == "" || t.Port < 1 || t.Port > 65535 {
			http.Error(w, "目标节点或端口无效", 400)
			return
		}
		if byNode[nid] == nil {
			byNode[nid] = map[int]bool{}
			nodeIDs = append(nodeIDs, nid)
		}
		byNode[nid][t.Port] = true
	}
	sort.Strings(nodeIDs)

	now := time.Now().UTC()
	updates := map[string]managedNode{}
	totalUpdated := 0

	for _, nid := range nodeIDs {
		n, ok := c.nodes[nid]
		if !ok || n.Role == "B" {
			http.Error(w, "入口节点 "+nid+" 不存在", 404)
			return
		}
		if n.Desired == nil {
			http.Error(w, "入口节点 "+nid+" 尚未完成首次规则同步", 409)
			return
		}
		ports := byNode[nid]
		nextPlan := n.Desired.Plan
		nextRules := make([]control.Mapping, 0, len(n.Desired.Plan.Rules))
		matched := 0

		for _, rule := range n.Desired.Plan.Rules {
			if !ports[rule.Port] {
				nextRules = append(nextRules, rule)
				continue
			}
			matched++
			switch action {
			case "delete":
				continue
			case "enable":
				rule.Disabled = false
			case "disable":
				rule.Disabled = true
			case "renew":
				if in.ClearExpiry {
					rule.ExpiresAt = nil
				} else if in.ExpiresAt != nil {
					t := in.ExpiresAt.UTC()
					rule.ExpiresAt = &t
				} else {
					base := now
					if !in.FromNow && rule.ExpiresAt != nil && rule.ExpiresAt.After(now) {
						base = rule.ExpiresAt.UTC()
					}
					t := base.AddDate(0, 0, in.AddDays)
					rule.ExpiresAt = &t
				}
				if in.EnableOnRenew {
					rule.Disabled = false
				}
			}
			nextRules = append(nextRules, rule)
		}
		if matched == 0 {
			continue
		}
		nextPlan.Rules = nextRules
		if err := nextPlan.Validate(); err != nil {
			http.Error(w, fmt.Sprintf("节点 %s 规则校验失败：%v", nid, err), 400)
			return
		}
		live := c.live[nid]
		if needsPolicy(nextPlan) && !live.PortPolicy && !(live.Seen.IsZero() && needsPolicy(n.Desired.Plan)) {
			http.Error(w, "节点 "+nid+" 尚未升级到支持端口到期/禁用策略的版本，请等待升级后再操作", 409)
			return
		}
		ver, err := nonce()
		if err != nil {
			http.Error(w, "生成配置版本失败", 500)
			return
		}
		n.Desired = &revision{Version: ver, Plan: nextPlan}
		var desc string
		switch action {
		case "renew":
			if in.ClearExpiry {
				desc = fmt.Sprintf("快捷续期 %d 条规则（设为长期有效）", matched)
			} else if in.ExpiresAt != nil {
				desc = fmt.Sprintf("快捷续期 %d 条规则（至 %s）", matched, in.ExpiresAt.Local().Format("2006-01-02 15:04"))
			} else {
				desc = fmt.Sprintf("快捷续期 %d 条规则（+%d 天）", matched, in.AddDays)
			}
		case "enable":
			desc = fmt.Sprintf("快捷启用 %d 条规则", matched)
		case "disable":
			desc = fmt.Sprintf("快捷禁用 %d 条规则", matched)
		case "delete":
			desc = fmt.Sprintf("快捷删除 %d 条规则", matched)
		}
		appendHistory(&n, desc+" "+shortID(ver))
		updates[nid] = n
		totalUpdated += matched
	}

	if totalUpdated == 0 {
		http.Error(w, "未找到匹配的目标规则，请刷新后重试", 404)
		return
	}
	if err := c.commitManyLocked(updates); err != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	jsonOut(w, map[string]int{
		"updatedNodes": len(updates),
		"updatedRules": totalUpdated,
	})
}
