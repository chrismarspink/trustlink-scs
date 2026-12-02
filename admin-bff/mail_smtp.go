package main

// mail_smtp.go: 메일 서버 계정 — 설정 › 시스템 화면에서 바꾼다(저장 즉시 적용).
//   · 저장: /var/lib/trustlink/mail-smtp.json (권한 600). 비밀번호는 화면·API 로 다시 내보내지 않는다.
//   · 저장한 적이 없으면 환경변수 SMTP_HOST·SMTP_PORT·SMTP_USER·SMTP_PASS·SMTP_FROM 을 쓴다(기존 동작 그대로).
//   · 화면에서 비밀번호를 비워 저장하면 환경변수의 비밀번호를 쓴다(파일에 옮겨 적지 않는다).
//   · 연결 시험은 로그인까지만 해 보고 메일은 보내지 않는다. 실패가 쌓이면 메일 서비스가 계정을 잠글 수 있다.

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type smtpConf struct {
	Host      string `json:"host"`
	Port      string `json:"port"`
	User      string `json:"user"`
	Pass      string `json:"pass,omitempty"`
	From      string `json:"from"`
	UpdatedBy string `json:"updatedBy,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
	source    string // file / env
	passEnv   bool   // 비밀번호는 환경변수 값
}

var smtpHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func smtpStorePath() string { return env("MAIL_SMTP_STORE", "/var/lib/trustlink/mail-smtp.json") }

func loadSMTP() smtpConf {
	e := smtpConf{Host: env("SMTP_HOST", ""), Port: env("SMTP_PORT", "465"), User: env("SMTP_USER", ""), Pass: env("SMTP_PASS", ""), source: "env"}
	e.From = env("SMTP_FROM", e.User)
	var c smtpConf
	if readJSONFile(smtpStorePath(), &c) != nil {
		e.passEnv = e.Pass != ""
		return e
	}
	c.source = "file"
	if c.Pass == "" && e.Pass != "" {
		c.Pass, c.passEnv = e.Pass, true
	}
	return c
}

// normSMTP: 형식 검사. 비밀번호는 여기서 보지 않는다.
func normSMTP(c *smtpConf) error {
	c.Host, c.Port, c.User, c.From = strings.TrimSpace(c.Host), strings.TrimSpace(c.Port), strings.TrimSpace(c.User), strings.TrimSpace(c.From)
	if !smtpHostRe.MatchString(c.Host) {
		return fmt.Errorf("메일 서버 주소 형식이 아닙니다(예: smtp.example.com)")
	}
	if c.Port == "" {
		c.Port = "465"
	}
	if n, err := strconv.Atoi(c.Port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("포트는 1~65535 (보통 465 또는 587)")
	}
	if len(c.User) > 200 || strings.ContainsAny(c.User, " \r\n") {
		return fmt.Errorf("로그인 계정 형식이 아닙니다")
	}
	if c.From == "" {
		c.From = c.User
	}
	if a, err := mail.ParseAddress(c.From); err != nil || a.Address != c.From {
		return fmt.Errorf("보내는 주소는 메일 주소여야 합니다")
	}
	return nil
}

func (m *Mailer) setSMTP(c smtpConf) {
	m.cfgMu.Lock()
	m.Host, m.Port, m.User, m.Pass, m.From = c.Host, c.Port, c.User, c.Pass, c.From
	m.cfgMu.Unlock()
}

// smtpNow: 지금 적용 중인 메일 서버 설정.
func (m *Mailer) smtpNow() smtpConf {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return smtpConf{Host: m.Host, Port: m.Port, User: m.User, Pass: m.Pass, From: m.From}
}

// smtpDial: 접속 + (계정이 있으면) 로그인. 465 는 암묵적 TLS, 그 외 포트는 STARTTLS.
func smtpDial(cf smtpConf) (*smtp.Client, error) {
	addr := net.JoinHostPort(cf.Host, cf.Port)
	tcfg := &tls.Config{ServerName: cf.Host}
	var c *smtp.Client
	if cf.Port == "465" {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, tcfg)
		if err != nil {
			return nil, err
		}
		if c, err = smtp.NewClient(conn, cf.Host); err != nil {
			conn.Close()
			return nil, err
		}
	} else {
		conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
		if err != nil {
			return nil, err
		}
		if c, err = smtp.NewClient(conn, cf.Host); err != nil {
			conn.Close()
			return nil, err
		}
		if err := c.StartTLS(tcfg); err != nil {
			c.Close()
			return nil, err
		}
	}
	if cf.User != "" {
		if err := c.Auth(smtp.PlainAuth("", cf.User, cf.Pass, cf.Host)); err != nil {
			c.Close()
			return nil, fmt.Errorf("인증 실패: %w", err)
		}
	}
	return c, nil
}

func smtpView(c smtpConf) map[string]any {
	return map[string]any{"host": c.Host, "port": c.Port, "user": c.User, "from": c.From, "hasPass": c.Pass != "", "passFromEnv": c.passEnv,
		"source": c.source, "updatedBy": c.UpdatedBy, "updatedAt": c.UpdatedAt}
}

// GET /api/mail/smtp — 비밀번호는 내보내지 않는다(있는지만).
func (s *Server) apiMailSMTPGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, smtpView(loadSMTP()))
}

type smtpIn struct {
	Host string `json:"host"`
	Port string `json:"port"`
	User string `json:"user"`
	Pass string `json:"pass"` // 비우면 지금 비밀번호 그대로
	From string `json:"from"`
}

func (in smtpIn) conf() (smtpConf, error) {
	c := smtpConf{Host: in.Host, Port: in.Port, User: in.User, Pass: in.Pass, From: in.From}
	return c, normSMTP(&c)
}

// PUT /api/mail/smtp {host, port, user, pass, from}
func (s *Server) apiMailSMTPPut(w http.ResponseWriter, r *http.Request) {
	var in smtpIn
	if json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in) != nil {
		writeJSON(w, 400, map[string]string{"error": "요청 형식 오류"})
		return
	}
	c, err := in.conf()
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	old := loadSMTP()
	if c.Pass == "" && old.source == "file" && !old.passEnv { // 비밀번호를 비우면 저장해 둔 값 그대로
		c.Pass = old.Pass
	}
	actor := w.Header().Get("X-User")
	c.UpdatedBy, c.UpdatedAt = actor, time.Now().UTC().Format(time.RFC3339)
	p := smtpStorePath()
	b, _ := json.MarshalIndent(c, "", " ")
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err == nil {
		if err = os.WriteFile(p+".tmp", b, 0o600); err == nil {
			err = os.Rename(p+".tmp", p)
		}
	}
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "저장 실패: " + err.Error()})
		return
	}
	now := loadSMTP()
	s.mail.setSMTP(now)
	if s.sor != nil {
		_ = s.sor.append(SoREvent{Actor: actor, Action: "mail-smtp", Status: "saved",
			Detail: map[string]any{"host": c.Host, "port": c.Port, "user": c.User, "from": c.From, "passChanged": in.Pass != "", "wasHost": old.Host, "wasUser": old.User, "wasFrom": old.From}})
	}
	writeJSON(w, 200, smtpView(now))
}

// DELETE /api/mail/smtp — 화면에서 저장한 값을 지우고 서버 설정(환경변수)으로 돌아간다.
func (s *Server) apiMailSMTPDelete(w http.ResponseWriter, r *http.Request) {
	if err := os.Remove(smtpStorePath()); err != nil && !os.IsNotExist(err) {
		writeJSON(w, 500, map[string]string{"error": "삭제 실패: " + err.Error()})
		return
	}
	now := loadSMTP()
	s.mail.setSMTP(now)
	if s.sor != nil {
		_ = s.sor.append(SoREvent{Actor: w.Header().Get("X-User"), Action: "mail-smtp", Status: "reset"})
	}
	writeJSON(w, 200, smtpView(now))
}

// POST /api/mail/smtp/test {host, port, user, pass, from} — 저장하지 않고 접속·로그인만 해 본다(메일은 보내지 않는다).
// 비밀번호를 비우면 지금 쓰는 비밀번호로 시험한다.
func (s *Server) apiMailSMTPTest(w http.ResponseWriter, r *http.Request) {
	var in smtpIn
	if json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in) != nil {
		writeJSON(w, 400, map[string]string{"error": "요청 형식 오류"})
		return
	}
	c, err := in.conf()
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if c.Pass == "" {
		c.Pass = loadSMTP().Pass
	}
	cl, err := smtpDial(c)
	if err != nil {
		msg := redactKey(err.Error(), c.Pass)
		hint := ""
		switch {
		case strings.Contains(msg, "인증 실패"):
			hint = "계정이나 비밀번호가 맞지 않거나, 메일 서비스가 외부 메일 프로그램(SMTP) 접속을 막고 있습니다. 실패가 여러 번 쌓이면 계정이 잠길 수 있으니 반복하지 마세요."
		case strings.Contains(msg, "timeout") || strings.Contains(msg, "refused") || strings.Contains(msg, "no such host"):
			hint = "메일 서버 주소와 포트를 확인하세요. 서버에서 그 포트로 나가는 길이 막혀 있을 수도 있습니다."
		}
		writeJSON(w, 200, map[string]any{"ok": false, "error": truncate(msg, 300), "hint": hint})
		return
	}
	_ = cl.Quit()
	writeJSON(w, 200, map[string]any{"ok": true})
}
