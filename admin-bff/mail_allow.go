package main

// mail_allow.go: 발송 허용 목록 — 켜져 있으면 목록에 있는 주소·도메인으로만 메일이 나간다.
//   · 항목은 주소(name@host) 또는 도메인(@host). 도메인은 그 도메인의 모든 주소를 허용한다.
//   · 설정 › 시스템 화면에서 켜고 끄고 고친다. 저장: /var/lib/trustlink/mail-allow.json
//   · 저장한 적이 없으면 환경변수 MAIL_ALLOWLIST 를 처음 값으로 쓴다: 값이 있으면 켜짐(그 주소 + 기본 도메인),
//     없으면 꺼짐(기존 동작 그대로 제한 없음).
// 꺼면 등록된 모든 주소로 나간다 — 고객 담당자 주소도 포함이다.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"time"
)

type mailAllowConf struct {
	Enabled   bool     `json:"enabled"`
	Entries   []string `json:"entries"`
	UpdatedBy string   `json:"updatedBy,omitempty"`
	UpdatedAt string   `json:"updatedAt,omitempty"`
	Source    string   `json:"source,omitempty"` // file(화면에서 저장) / env(환경변수에서 온 처음 값) — 저장하지 않는다
}

// 처음 값에 더하는 도메인(2026-12-02 결정): 사내 주소와 시험에 쓰는 개인 메일.
var mailAllowDefaults = []string{"@innotium.com", "@gmail.com", "@naver.com"}

var mailDomainRe = regexp.MustCompile(`^@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func mailAllowPath() string { return env("MAIL_ALLOW_STORE", "/var/lib/trustlink/mail-allow.json") }

// normMailAllow: 항목을 소문자로 다듬고 형식을 본다. 중복은 하나로.
func normMailAllow(in []string) ([]string, error) {
	out, seen := []string{}, map[string]bool{}
	for _, e := range in {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		if strings.HasPrefix(e, "@") {
			if !mailDomainRe.MatchString(e) {
				return nil, errors.New("도메인 형식이 아닙니다: " + e + " (예: @example.com)")
			}
		} else if a, err := mail.ParseAddress(e); err != nil || a.Address != e || !mailDomainRe.MatchString(e[strings.LastIndex(e, "@"):]) {
			return nil, errors.New("메일 주소 형식이 아닙니다: " + e)
		}
		seen[e] = true
		out = append(out, e)
	}
	if len(out) > 200 {
		return nil, errors.New("항목은 200개까지")
	}
	sort.Strings(out)
	return out, nil
}

func loadMailAllow() mailAllowConf {
	var c mailAllowConf
	if readJSONFile(mailAllowPath(), &c) == nil {
		if c.Entries == nil {
			c.Entries = []string{}
		}
		c.Source = "file"
		return c
	}
	envList, _ := normMailAllow(strings.Split(env("MAIL_ALLOWLIST", ""), ","))
	all, _ := normMailAllow(append(append([]string{}, envList...), mailAllowDefaults...))
	return mailAllowConf{Enabled: len(envList) > 0, Entries: all, Source: "env"}
}

// setAllow: 지금 적용할 목록으로 바꾼다. 꺼져 있으면 제한 없음(nil).
func (m *Mailer) setAllow(c mailAllowConf) {
	var set map[string]bool
	if c.Enabled {
		set = map[string]bool{}
		for _, e := range c.Entries {
			set[e] = true
		}
	}
	m.allowMu.Lock()
	m.Allow = set
	m.allowMu.Unlock()
}

// allowList: 지금 적용 중인 항목(꺼져 있으면 빈 목록).
func (m *Mailer) allowList() []string {
	m.allowMu.RLock()
	defer m.allowMu.RUnlock()
	out := []string{}
	for a := range m.Allow {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// GET /api/mail/allow
func (s *Server) apiMailAllowGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, loadMailAllow())
}

// PUT /api/mail/allow {enabled, entries}
func (s *Server) apiMailAllowPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool     `json:"enabled"`
		Entries []string `json:"entries"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in) != nil {
		writeJSON(w, 400, map[string]string{"error": "요청 형식 오류"})
		return
	}
	entries, err := normMailAllow(in.Entries)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if in.Enabled && len(entries) == 0 {
		writeJSON(w, 400, map[string]string{"error": "허용 목록을 켜려면 항목이 하나 이상 있어야 합니다(비어 있으면 아무에게도 보내지 못합니다)"})
		return
	}
	actor := w.Header().Get("X-User")
	old := loadMailAllow()
	c := mailAllowConf{Enabled: in.Enabled, Entries: entries, UpdatedBy: actor, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := writeJSONFile(mailAllowPath(), c); err != nil {
		writeJSON(w, 500, map[string]string{"error": "저장 실패: " + err.Error()})
		return
	}
	s.mail.setAllow(c)
	if s.sor != nil {
		_ = s.sor.append(SoREvent{Actor: actor, Action: "mail-allowlist", Status: map[bool]string{true: "on", false: "off"}[c.Enabled],
			Detail: map[string]any{"entries": entries, "wasEnabled": old.Enabled, "was": old.Entries}})
	}
	c.Source = "file"
	writeJSON(w, 200, c)
}
