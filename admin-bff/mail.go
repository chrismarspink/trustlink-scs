package main

// mail.go: 통보 메일 발송(SMTP). stdlib 전용 — 465 는 암묵적 TLS, 그 외 포트는 STARTTLS.
// 발송 허용 목록이 켜져 있으면 목록의 주소·도메인으로만 보낸다(오발송 방지). 나머지 수신자는 버리고 기록한다.
// 목록은 설정 › 시스템 화면에서 켜고 끄고 고친다(mail_allow.go). 처음 값은 환경변수 MAIL_ALLOWLIST 에서 온다.

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"strings"
	"sync"
	"time"
)

type Mailer struct {
	Host, Port, User, Pass, From string
	Allow                        map[string]bool // nil 이면 제한 없음. 주소 또는 "@도메인"
	allowMu                      sync.RWMutex
}

func newMailer() *Mailer {
	m := &Mailer{
		Host: env("SMTP_HOST", ""), Port: env("SMTP_PORT", "465"),
		User: env("SMTP_USER", ""), Pass: env("SMTP_PASS", ""),
	}
	m.From = env("SMTP_FROM", m.User)
	m.setAllow(loadMailAllow())
	return m
}

func (m *Mailer) Configured() bool { return m.Host != "" && m.From != "" }

// plusBase: "name+tag@host" → "name@host". 더하기 주소는 같은 우편함으로 가는 별칭이라, 허용 목록에서는 같은 주소로 본다
// (한 사람이 여러 계정에 서로 다른 주소를 넣어 시험할 수 있게 — 계정마다 메일 주소가 달라야 한다).
func plusBase(a string) string {
	local, host, ok := strings.Cut(a, "@")
	if !ok {
		return a
	}
	local, _, _ = strings.Cut(local, "+")
	return local + "@" + host
}

// filter: 허용 목록 밖의 수신자를 걸러 (보낼 것, 버린 것) 을 돌려준다.
func (m *Mailer) filter(to []string) (ok, dropped []string) {
	m.allowMu.RLock()
	defer m.allowMu.RUnlock()
	for _, a := range to {
		n := strings.ToLower(strings.TrimSpace(a))
		_, host, _ := strings.Cut(n, "@")
		if m.Allow == nil || m.Allow[n] || m.Allow[plusBase(n)] || (host != "" && m.Allow["@"+host]) {
			ok = append(ok, a)
		} else {
			dropped = append(dropped, a)
		}
	}
	return
}

// mailAttachment: 첨부 파일(PDF 등).
type mailAttachment struct {
	Name, Type string
	Data       []byte
	CID        string // 본문 안에 넣는 그림(Inline)일 때 Content-ID
}

// mailContent: 평문(필수) + HTML(선택) + 첨부.
type mailContent struct {
	Text, HTML  string
	Attachments []mailAttachment
	Inline      []mailAttachment // HTML 본문이 cid: 로 가리키는 그림(회사 로고)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func writeB64(b *bytes.Buffer, data []byte) {
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
}

// buildMessage: UTF-8 평문 메일(제목은 RFC 2047, 본문은 base64).
func buildMessage(from string, to []string, subject, body string, now time.Time) []byte {
	return buildMessageRich(from, to, subject, mailContent{Text: body}, now, "")
}

// buildMessageRich: 평문만이면 단일 파트, HTML 이 있으면 multipart/alternative, 첨부가 있으면 multipart/mixed 로 감싼다.
func buildMessageRich(from string, to []string, subject string, c mailContent, now time.Time, boundary string) []byte {
	if boundary == "" {
		boundary = fmt.Sprintf("tl-%d", now.UnixNano())
	}
	var b bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	h("From", (&mail.Address{Name: "TrustLink", Address: from}).String())
	h("To", strings.Join(to, ", "))
	h("Subject", mime.BEncoding.Encode("UTF-8", subject))
	h("Date", now.Format(time.RFC1123Z))
	h("MIME-Version", "1.0")
	part := func(ct string, data []byte, extra ...string) {
		h("Content-Type", ct)
		h("Content-Transfer-Encoding", "base64")
		for i := 0; i+1 < len(extra); i += 2 {
			h(extra[i], extra[i+1])
		}
		b.WriteString("\r\n")
		writeB64(&b, data)
	}
	body := func() {
		if c.HTML == "" {
			part(`text/plain; charset="UTF-8"`, []byte(c.Text))
			return
		}
		alt := boundary + "-alt"
		h("Content-Type", `multipart/alternative; boundary="`+alt+`"`)
		b.WriteString("\r\n--" + alt + "\r\n")
		part(`text/plain; charset="UTF-8"`, []byte(c.Text))
		b.WriteString("--" + alt + "\r\n")
		if len(c.Inline) == 0 {
			part(`text/html; charset="UTF-8"`, []byte(c.HTML))
		} else { // HTML + 본문 안 그림 = multipart/related
			rel := boundary + "-rel"
			h("Content-Type", `multipart/related; boundary="`+rel+`"`)
			b.WriteString("\r\n--" + rel + "\r\n")
			part(`text/html; charset="UTF-8"`, []byte(c.HTML))
			for _, a := range c.Inline {
				b.WriteString("--" + rel + "\r\n")
				part(a.Type, a.Data, "Content-ID", "<"+a.CID+">", "Content-Disposition", mime.FormatMediaType("inline", map[string]string{"filename": a.Name}))
			}
			b.WriteString("--" + rel + "--\r\n")
		}
		b.WriteString("--" + alt + "--\r\n")
	}
	if len(c.Attachments) == 0 {
		body()
		return b.Bytes()
	}
	h("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
	b.WriteString("\r\n--" + boundary + "\r\n")
	body()
	for _, a := range c.Attachments {
		b.WriteString("--" + boundary + "\r\n")
		name := mime.BEncoding.Encode("UTF-8", a.Name)
		part(a.Type+`; name="`+name+`"`, a.Data, "Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": a.Name}))
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes()
}

// Send: 허용된 수신자에게 평문 발송. 보낸 주소·버린 주소를 돌려준다.
func (m *Mailer) Send(to []string, subject, body string) (sent, dropped []string, err error) {
	return m.SendRich(to, subject, mailContent{Text: body})
}

// SendRich: HTML 본문·첨부 포함 발송.
func (m *Mailer) SendRich(to []string, subject string, content mailContent) (sent, dropped []string, err error) {
	if !m.Configured() {
		return nil, nil, fmt.Errorf("메일 서버 미설정(SMTP_HOST)")
	}
	sent, dropped = m.filter(to)
	if len(sent) == 0 {
		return nil, dropped, nil
	}
	addr := net.JoinHostPort(m.Host, m.Port)
	tcfg := &tls.Config{ServerName: m.Host}
	var c *smtp.Client
	if m.Port == "465" {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, tcfg)
		if err != nil {
			return nil, dropped, err
		}
		if c, err = smtp.NewClient(conn, m.Host); err != nil {
			conn.Close()
			return nil, dropped, err
		}
	} else {
		conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
		if err != nil {
			return nil, dropped, err
		}
		if c, err = smtp.NewClient(conn, m.Host); err != nil {
			conn.Close()
			return nil, dropped, err
		}
		if err := c.StartTLS(tcfg); err != nil {
			c.Close()
			return nil, dropped, err
		}
	}
	defer c.Close()
	if m.User != "" {
		if err := c.Auth(smtp.PlainAuth("", m.User, m.Pass, m.Host)); err != nil {
			return nil, dropped, fmt.Errorf("인증 실패: %w", err)
		}
	}
	if err := c.Mail(m.From); err != nil {
		return nil, dropped, fmt.Errorf("보내는 주소 거부: %w", err)
	}
	for _, a := range sent {
		if err := c.Rcpt(a); err != nil {
			return nil, dropped, fmt.Errorf("받는 주소 거부(%s): %w", a, err)
		}
	}
	wc, err := c.Data()
	if err != nil {
		return nil, dropped, err
	}
	if _, err := wc.Write(buildMessageRich(m.From, sent, subject, content, time.Now(), "")); err != nil {
		return nil, dropped, err
	}
	if err := wc.Close(); err != nil {
		return nil, dropped, err
	}
	return sent, dropped, c.Quit()
}

// GET /api/mail — 메일 설정 상태(비밀번호 제외).
func (s *Server) apiMailStatus(w http.ResponseWriter, r *http.Request) {
	allow := s.mail.allowList()
	writeJSON(w, 200, map[string]any{
		"configured": s.mail.Configured(), "host": s.mail.Host, "port": s.mail.Port,
		"from": s.mail.From, "allowlist": allow,
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
