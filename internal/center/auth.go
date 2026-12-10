package center

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"stest-relay/install"
	"stest-relay/internal/control"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed web/login.html
var loginPage []byte

type credential struct {
	Username   string
	Salt, Hash []byte
	Initial    bool
}
type userRecord struct {
	Username  string    `json:"username"`
	Note      string    `json:"note,omitempty"`
	Salt      []byte    `json:"salt"`
	Hash      []byte    `json:"hash"`
	Nodes     []string  `json:"nodes"`
	Disabled  bool      `json:"disabled,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}
type userView struct {
	Username  string    `json:"username"`
	Note      string    `json:"note,omitempty"`
	Nodes     []string  `json:"nodes"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"createdAt"`
}
type sessionInfo struct {
	Username string
	Admin    bool
	Expires  time.Time
}
type sessions struct {
	mu        sync.Mutex
	cred      credential
	path      string
	usersPath string
	users     map[string]userRecord
	tokens    map[string]sessionInfo
	attempts  map[string]attempt
}
type attempt struct {
	N     int
	Until time.Time
}

func makeHash(pw string) ([]byte, []byte, error) {
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return nil, nil, e
	}
	hash, e := pbkdf2.Key(sha256.New, pw, salt, 600000, 32)
	return salt, hash, e
}
func makeCredential(user, pw string, initial bool) (credential, error) {
	salt, hash, e := makeHash(pw)
	return credential{user, salt, hash, initial}, e
}
func openSessions(path, legacy string) (*sessions, error) {
	usersPath := strings.TrimSuffix(path, ".admin") + ".users"
	s := &sessions{
		path:      path,
		usersPath: usersPath,
		users:     map[string]userRecord{},
		tokens:    map[string]sessionInfo{},
		attempts:  map[string]attempt{},
	}
	rawUsers, ue := os.ReadFile(usersPath)
	if ue == nil {
		if ue = json.Unmarshal(rawUsers, &s.users); ue != nil {
			return nil, ue
		}
		if s.users == nil {
			return nil, errors.New("invalid users file")
		}
		for k, u := range s.users {
			if k == "" || u.Username != k || len(u.Salt) != 16 || len(u.Hash) != 32 {
				return nil, errors.New("invalid user record in users file")
			}
			if u.Nodes == nil {
				u.Nodes = []string{}
				s.users[k] = u
			}
		}
	} else if !os.IsNotExist(ue) {
		return nil, ue
	}
	raw, e := os.ReadFile(path)
	if e == nil {
		if e = json.Unmarshal(raw, &s.cred); e != nil {
			return nil, e
		}
		if s.cred.Username == "" || len(s.cred.Salt) != 16 || len(s.cred.Hash) != 32 {
			return nil, errors.New("invalid administrator credential file")
		}
		return s, nil
	}
	if !os.IsNotExist(e) {
		return nil, e
	}
	if legacy == "" {
		legacy = "admin"
	}
	s.cred, e = makeCredential("admin", legacy, true)
	if e == nil {
		e = control.SaveJSON(path, s.cred)
	}
	return s, e
}
func matchesHash(salt, hash []byte, pw string) bool {
	h, e := pbkdf2.Key(sha256.New, pw, salt, 600000, 32)
	return e == nil && subtle.ConstantTimeCompare(h, hash) == 1
}
func matches(c credential, pw string) bool {
	return matchesHash(c.Salt, c.Hash, pw)
}

const sessionName = "stest_session"

func sessionID(r *http.Request) string {
	c, e := r.Cookie(sessionName)
	if e != nil {
		return ""
	}
	return digest(c.Value)
}
func cookie(w http.ResponseWriter, r *http.Request, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: sessionName, Value: value, Path: "/", MaxAge: seconds, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}
func (s *sessions) revokeUserLocked(username string) {
	for k, v := range s.tokens {
		if !v.Admin && v.Username == username {
			delete(s.tokens, k)
		}
	}
}
func (s *sessions) sessionStateLocked(id string, now time.Time) (sessionInfo, bool) {
	sess, exists := s.tokens[id]
	active := exists && now.Before(sess.Expires)
	if active && !sess.Admin {
		u, ok := s.users[sess.Username]
		if !ok || u.Disabled {
			delete(s.tokens, id)
			active = false
		}
	}
	return sess, active
}
func (s *sessions) handleChange(w http.ResponseWriter, r *http.Request, id string, in struct{ Username, Password string }) {
	s.mu.Lock()
	sess, active := s.sessionStateLocked(id, time.Now())
	if !active || !sess.Admin || !s.cred.Initial {
		s.mu.Unlock()
		http.Error(w, "请重新登录", 401)
		return
	}
	if !control.NodeID.MatchString(in.Username) || len(in.Username) < 3 || strings.EqualFold(in.Username, "admin") || len([]rune(in.Password)) < 12 || strings.EqualFold(in.Password, in.Username) {
		s.mu.Unlock()
		http.Error(w, "请更换账号及密码：账号 3–64 位字母、数字、下划线或短横线；新密码至少 12 个字符。", 400)
		return
	}
	for name := range s.users {
		if strings.EqualFold(name, in.Username) {
			s.mu.Unlock()
			http.Error(w, "该账号已被客户使用，请更换账号", 409)
			return
		}
	}
	credSnap := s.cred
	s.mu.Unlock()

	if matches(credSnap, in.Password) {
		http.Error(w, "请更换账号及密码：账号 3–64 位字母、数字、下划线或短横线；新密码至少 12 个字符。", 400)
		return
	}
	next, e := makeCredential(in.Username, in.Password, false)
	if e != nil {
		http.Error(w, "保存失败", 500)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sess, active = s.sessionStateLocked(id, time.Now())
	if !active || !sess.Admin || !s.cred.Initial || !bytes.Equal(s.cred.Hash, credSnap.Hash) {
		http.Error(w, "请重新登录", 401)
		return
	}
	for name := range s.users {
		if strings.EqualFold(name, in.Username) {
			http.Error(w, "该账号已被客户使用，请更换账号", 409)
			return
		}
	}
	if control.SaveJSON(s.path, next) != nil {
		http.Error(w, "保存失败", 500)
		return
	}
	s.cred = next
	clear(s.tokens)
	clear(s.attempts)
	cookie(w, r, "", -1)
	jsonOut(w, struct{}{})
}
func (s *sessions) handleLogin(w http.ResponseWriter, r *http.Request, id string, in struct{ Username, Password string }) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.attempts {
		if !now.Before(v.Until) {
			delete(s.attempts, k)
		}
	}
	a := s.attempts[ip]
	if a.N >= 8 || len(s.attempts) >= 4096 {
		s.mu.Unlock()
		http.Error(w, "尝试过多，请稍后再试", 429)
		return
	}
	var isAdmin, hasCandidate bool
	var salt, hash []byte
	if in.Username == s.cred.Username {
		isAdmin, hasCandidate = true, true
		salt, hash = append([]byte(nil), s.cred.Salt...), append([]byte(nil), s.cred.Hash...)
	} else if u, ok := s.users[in.Username]; ok {
		hasCandidate = true
		salt, hash = append([]byte(nil), u.Salt...), append([]byte(nil), u.Hash...)
	}
	s.mu.Unlock()

	matched := hasCandidate && matchesHash(salt, hash, in.Password)

	now = time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.attempts {
		if !now.Before(v.Until) {
			delete(s.attempts, k)
		}
	}
	a = s.attempts[ip]
	if a.N >= 8 || len(s.attempts) >= 4096 {
		http.Error(w, "尝试过多，请稍后再试", 429)
		return
	}
	var nextSess sessionInfo
	var needChange bool
	if isAdmin {
		if !matched || in.Username != s.cred.Username || !bytes.Equal(s.cred.Hash, hash) {
			if a.N == 0 {
				a.Until = now.Add(5 * time.Minute)
			}
			a.N++
			s.attempts[ip] = a
			http.Error(w, "账号或密码错误", 401)
			return
		}
		needChange = s.cred.Initial
		ttl := 8 * time.Hour
		if needChange {
			ttl = 10 * time.Minute
		}
		nextSess = sessionInfo{Username: s.cred.Username, Admin: true, Expires: now.Add(ttl)}
	} else {
		u, ok := s.users[in.Username]
		if !matched || !ok || !bytes.Equal(u.Hash, hash) {
			if a.N == 0 {
				a.Until = now.Add(5 * time.Minute)
			}
			a.N++
			s.attempts[ip] = a
			http.Error(w, "账号或密码错误", 401)
			return
		}
		if u.Disabled {
			http.Error(w, "该账号已被停用，请联系管理员", 403)
			return
		}
		nextSess = sessionInfo{Username: u.Username, Admin: false, Expires: now.Add(8 * time.Hour)}
	}
	delete(s.attempts, ip)
	for k, v := range s.tokens {
		if !now.Before(v.Expires) {
			delete(s.tokens, k)
		}
	}
	key, e := nonce()
	if e != nil {
		http.Error(w, "无法登录", 500)
		return
	}
	delete(s.tokens, id)
	s.tokens[digest(key)] = nextSess
	cookie(w, r, key, int(time.Until(nextSess.Expires).Seconds()))
	role := "user"
	if nextSess.Admin {
		role = "admin"
	}
	jsonOut(w, map[string]any{"change": needChange, "role": role, "username": nextSess.Username})
}
func (s *sessions) gate(w http.ResponseWriter, r *http.Request) (sessionInfo, bool) {
	path := r.URL.Path
	id := sessionID(r)
	if path == "/auth/login" || path == "/auth/change" {
		if r.Method != "POST" || r.Header.Get("X-Center-Request") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "无效请求", 403)
			return sessionInfo{}, false
		}
		var in struct{ Username, Password string }
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if readBody(w, r, &in) != nil || len(in.Password) > 512 {
			http.Error(w, "输入无效", 400)
			return sessionInfo{}, false
		}
		in.Username = strings.TrimSpace(in.Username)
		if path == "/auth/change" {
			s.handleChange(w, r, id, in)
		} else {
			s.handleLogin(w, r, id, in)
		}
		return sessionInfo{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, active := s.sessionStateLocked(id, time.Now())
	if path == "/login" && r.Method == "GET" {
		if active && (!sess.Admin || !s.cred.Initial) {
			http.Redirect(w, r, "/", 303)
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(loginPage)
		}
		return sessionInfo{}, false
	}
	if strings.HasPrefix(path, "/auth/") {
		if path == "/auth/status" && r.Method == "GET" {
			jsonOut(w, map[string]bool{"change": active && sess.Admin && s.cred.Initial})
			return sessionInfo{}, false
		}
		if r.Method != "POST" || r.Header.Get("X-Center-Request") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "无效请求", 403)
			return sessionInfo{}, false
		}
		if path == "/auth/logout" {
			delete(s.tokens, id)
			cookie(w, r, "", -1)
			jsonOut(w, struct{}{})
		} else {
			http.NotFound(w, r)
		}
		return sessionInfo{}, false
	}
	if !active || (sess.Admin && s.cred.Initial) {
		if path == "/" && r.Method == "GET" {
			http.Redirect(w, r, "/login", 303)
		} else if active {
			http.Error(w, "须先更换管理员账号和密码", 403)
		} else {
			http.Error(w, "请登录", 401)
		}
		return sessionInfo{}, false
	}
	return sess, true
}

func (s *sessions) me(sess sessionInfo) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	ver := install.Version()
	if sess.Admin {
		return map[string]any{"username": sess.Username, "role": "admin", "note": "", "version": ver}
	}
	u := s.users[sess.Username]
	return map[string]any{"username": u.Username, "role": "user", "note": u.Note, "version": ver}
}

func (s *sessions) allowedNodes(sess sessionInfo) map[string]bool {
	if sess.Admin {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed := map[string]bool{}
	for _, id := range s.users[sess.Username].Nodes {
		allowed[id] = true
	}
	return allowed
}

func (s *sessions) canAccess(sess sessionInfo, nodeID string) bool {
	if sess.Admin {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.users[sess.Username].Nodes, nodeID)
}

func (s *sessions) nodeOwners() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	owners := map[string][]string{}
	for _, u := range s.users {
		for _, id := range u.Nodes {
			owners[id] = append(owners[id], u.Username)
		}
	}
	for id := range owners {
		sort.Strings(owners[id])
	}
	return owners
}

func (s *sessions) listUsers() []userView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]userView, 0, len(s.users))
	for _, u := range s.users {
		nodes := append([]string{}, u.Nodes...)
		sort.Strings(nodes)
		out = append(out, userView{
			Username:  u.Username,
			Note:      u.Note,
			Nodes:     nodes,
			Disabled:  u.Disabled,
			CreatedAt: u.CreatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

func normalizeNodeList(nodes []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(nodes))
	for _, id := range nodes {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (s *sessions) createUser(username, password, note string, nodes []string) (userView, int, string) {
	username = strings.TrimSpace(username)
	note = strings.TrimSpace(note)
	if !control.NodeID.MatchString(username) || len(username) < 2 {
		return userView{}, 400, "账号须为 2–64 位字母、数字、下划线或短横线"
	}
	if utf8.RuneCountInString(password) < 6 || len(password) > 512 {
		return userView{}, 400, "密码长度须为 6–512 位"
	}
	if utf8.RuneCountInString(note) > 80 {
		return userView{}, 400, "备注最多 80 个字符"
	}
	salt, hash, e := makeHash(password)
	if e != nil {
		return userView{}, 500, "密码加密失败"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.EqualFold(username, "admin") || strings.EqualFold(username, s.cred.Username) {
		return userView{}, 409, "不能与管理员账号冲突"
	}
	for existing := range s.users {
		if strings.EqualFold(existing, username) {
			return userView{}, 409, "该用户账号已存在"
		}
	}
	rec := userRecord{
		Username:  username,
		Note:      note,
		Salt:      salt,
		Hash:      hash,
		Nodes:     normalizeNodeList(nodes),
		CreatedAt: time.Now().UTC(),
	}
	s.users[username] = rec
	if e := control.SaveJSON(s.usersPath, s.users); e != nil {
		delete(s.users, username)
		return userView{}, 500, "保存用户失败"
	}
	return userView{
		Username:  rec.Username,
		Note:      rec.Note,
		Nodes:     append([]string{}, rec.Nodes...),
		Disabled:  rec.Disabled,
		CreatedAt: rec.CreatedAt,
	}, 200, ""
}

func (s *sessions) updateUser(username, password, note string, nodes []string, disabled bool) (userView, int, string) {
	username = strings.TrimSpace(username)
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > 80 {
		return userView{}, 400, "备注最多 80 个字符"
	}
	var salt, hash []byte
	if password != "" {
		if utf8.RuneCountInString(password) < 6 || len(password) > 512 {
			return userView{}, 400, "新密码长度须为 6–512 位"
		}
		var e error
		salt, hash, e = makeHash(password)
		if e != nil {
			return userView{}, 500, "密码加密失败"
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.users[username]
	if !ok {
		return userView{}, 404, "用户不存在"
	}
	next := old
	next.Note = note
	next.Nodes = normalizeNodeList(nodes)
	next.Disabled = disabled
	revoke := disabled
	if password != "" {
		next.Salt = salt
		next.Hash = hash
		revoke = true
	}
	s.users[username] = next
	if e := control.SaveJSON(s.usersPath, s.users); e != nil {
		s.users[username] = old
		return userView{}, 500, "保存用户失败"
	}
	if revoke {
		s.revokeUserLocked(username)
	}
	return userView{
		Username:  next.Username,
		Note:      next.Note,
		Nodes:     append([]string{}, next.Nodes...),
		Disabled:  next.Disabled,
		CreatedAt: next.CreatedAt,
	}, 200, ""
}

func (s *sessions) deleteUser(username string) (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	username = strings.TrimSpace(username)
	old, ok := s.users[username]
	if !ok {
		return 404, "用户不存在"
	}
	delete(s.users, username)
	if e := control.SaveJSON(s.usersPath, s.users); e != nil {
		s.users[username] = old
		return 500, "删除用户失败"
	}
	s.revokeUserLocked(username)
	return 200, ""
}

func (s *sessions) removeNode(nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	backup := map[string]userRecord{}
	for name, u := range s.users {
		if !slices.Contains(u.Nodes, nodeID) {
			continue
		}
		backup[name] = u
		filtered := make([]string, 0, len(u.Nodes))
		for _, id := range u.Nodes {
			if id != nodeID {
				filtered = append(filtered, id)
			}
		}
		u.Nodes = filtered
		s.users[name] = u
		changed = true
	}
	if !changed {
		return nil
	}
	if e := control.SaveJSON(s.usersPath, s.users); e != nil {
		for name, u := range backup {
			s.users[name] = u
		}
		return e
	}
	return nil
}
