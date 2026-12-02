package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMailAllowlist(t *testing.T) {
	m := &Mailer{Allow: map[string]bool{"dev@example.com": true}}
	ok, dropped := m.filter([]string{"Dev@Example.com", "acme1@innotium.local"})
	if len(ok) != 1 || len(dropped) != 1 || dropped[0] != "acme1@innotium.local" {
		t.Fatalf("ok=%v dropped=%v", ok, dropped)
	}
	// 더하기 주소(name+tag@)는 허용된 주소의 별칭으로 본다. 다른 사람·다른 도메인은 여전히 막는다
	ok, dropped = m.filter([]string{"dev+001@example.com", "dev2+001@example.com", "dev+001@evil.com"})
	if len(ok) != 1 || ok[0] != "dev+001@example.com" || len(dropped) != 2 {
		t.Fatalf("더하기 주소: ok=%v dropped=%v", ok, dropped)
	}
	if ok, _ := (&Mailer{}).filter([]string{"a@b.c"}); len(ok) != 1 {
		t.Fatal("빈 허용 목록은 제한 없음이어야 함")
	}
}

func TestBuildMessageKorean(t *testing.T) {
	msg := string(buildMessage("trustlink@innotium.com", []string{"a@b.c"}, "[TrustLink] 시험", "본문", time.Unix(0, 0)))
	for _, want := range []string{`From: "TrustLink" <trustlink@innotium.com>`, "Subject: =?UTF-8?b?", "Content-Transfer-Encoding: base64", "\r\n\r\n67O466y4\r\n"} {
		if !strings.Contains(msg, want) {
			t.Errorf("메시지에 %q 없음:\n%s", want, msg)
		}
	}
}

// 실제 발송(opt-in): MAIL_TEST_TO 와 SMTP_* 환경 변수가 있을 때만.
func TestMailSendIntegration(t *testing.T) {
	to := os.Getenv("MAIL_TEST_TO")
	if to == "" {
		t.Skip("MAIL_TEST_TO 미설정")
	}
	sent, dropped, err := newMailer().Send([]string{to}, "[TrustLink] 메일 발송 시험(통합 시험)", "TrustLink BFF mail.go 통합 시험 메일입니다.")
	if err != nil || len(sent) != 1 {
		t.Fatalf("sent=%v dropped=%v err=%v", sent, dropped, err)
	}
}

// 발송 허용 목록: 도메인(@host) 항목, 켜기·끄기, 환경변수에서 오는 처음 값, 화면에서 저장.
func TestMailAllowSettings(t *testing.T) {
	t.Setenv("MAIL_ALLOW_STORE", filepath.Join(t.TempDir(), "mail-allow.json"))
	t.Setenv("MAIL_ALLOWLIST", "")
	if c := loadMailAllow(); c.Enabled || len(c.Entries) != 3 {
		t.Fatalf("환경변수가 없으면 꺼짐(기존 동작 그대로): %+v", c)
	}
	t.Setenv("MAIL_ALLOWLIST", "Owner@Example.com")
	c := loadMailAllow()
	if !c.Enabled || c.Source != "env" || len(c.Entries) != 4 {
		t.Fatalf("환경변수가 있으면 켜짐 + 기본 도메인: %+v", c)
	}
	m := newMailer()
	ok, dropped := m.filter([]string{"owner@example.com", "a@gmail.com", "b@naver.com", "c@innotium.com", "x@customer.co.kr", "y@notgmail.com", "z@sub.gmail.com"})
	if len(ok) != 4 || len(dropped) != 3 {
		t.Fatalf("도메인 허용: ok=%v dropped=%v", ok, dropped)
	}
	s := &Server{mail: m}
	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.apiMailAllowPut(w, httptest.NewRequest("PUT", "/api/mail/allow", strings.NewReader(body)))
		return w
	}
	for _, bad := range []string{`{"enabled":true,"entries":[]}`, `{"enabled":true,"entries":["@"]}`, `{"enabled":true,"entries":["not an address"]}`, `{"enabled":true,"entries":["a@b"]}`} {
		if w := put(bad); w.Code != 400 {
			t.Errorf("거부해야 함 %s: %d", bad, w.Code)
		}
	}
	if w := put(`{"enabled":true,"entries":["@Example.com","solo@other.org","@example.com"]}`); w.Code != 200 {
		t.Fatalf("저장: %d %s", w.Code, w.Body.String())
	}
	if ok, dropped = m.filter([]string{"any@example.com", "solo@other.org", "a@gmail.com"}); len(ok) != 2 || len(dropped) != 1 {
		t.Fatalf("저장한 목록이 바로 적용: ok=%v dropped=%v", ok, dropped)
	}
	if c := loadMailAllow(); c.Source != "file" || len(c.Entries) != 2 {
		t.Fatalf("저장한 값이 환경변수보다 우선: %+v", c)
	}
	if w := put(`{"enabled":false,"entries":["@example.com"]}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if ok, _ = m.filter([]string{"x@customer.co.kr"}); len(ok) != 1 || len(m.allowList()) != 0 {
		t.Fatal("끄면 제한 없음")
	}
	if c := loadMailAllow(); c.Enabled || len(c.Entries) != 1 {
		t.Fatalf("꺼도 항목은 남는다: %+v", c)
	}
}

// 메일 서버 계정: 화면에서 저장한 값이 환경변수보다 우선하고 바로 적용된다. 비밀번호는 응답에 나오지 않는다.
func TestMailSMTPSettings(t *testing.T) {
	t.Setenv("MAIL_SMTP_STORE", filepath.Join(t.TempDir(), "mail-smtp.json"))
	t.Setenv("MAIL_ALLOW_STORE", filepath.Join(t.TempDir(), "mail-allow.json"))
	t.Setenv("SMTP_HOST", "old.example.com")
	t.Setenv("SMTP_USER", "old@example.com")
	t.Setenv("SMTP_PASS", "env-secret-1")
	t.Setenv("SMTP_FROM", "")
	m := newMailer()
	if c := m.smtpNow(); c.Host != "old.example.com" || c.From != "old@example.com" || c.Port != "465" || !m.Configured() {
		t.Fatalf("환경변수 값으로 시작: %+v", c)
	}
	s := &Server{mail: m}
	do := func(h func(http.ResponseWriter, *http.Request), method, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(method, "/api/mail/smtp", strings.NewReader(body)))
		return w
	}
	for _, bad := range []string{`{"host":"bad host","from":"a@b.co"}`, `{"host":"smtp.example.com","port":"70000","from":"a@b.co"}`, `{"host":"smtp.example.com","from":"not-an-address"}`} {
		if w := do(s.apiMailSMTPPut, "PUT", bad); w.Code != 400 {
			t.Errorf("거부해야 함 %s: %d", bad, w.Code)
		}
	}
	// 비밀번호를 비워 저장 → 환경변수 비밀번호를 쓰되 파일에는 적지 않는다
	w := do(s.apiMailSMTPPut, "PUT", `{"host":"smtp.new.example.com","port":"587","user":"new@example.com","from":"trustlink@example.com"}`)
	if w.Code != 200 || strings.Contains(w.Body.String(), "env-secret") || !strings.Contains(w.Body.String(), `"passFromEnv":true`) {
		t.Fatalf("저장: %d %s", w.Code, w.Body.String())
	}
	if b, _ := os.ReadFile(os.Getenv("MAIL_SMTP_STORE")); strings.Contains(string(b), "env-secret") {
		t.Fatal("환경변수 비밀번호가 파일에 적혔다")
	}
	if c := m.smtpNow(); c.Host != "smtp.new.example.com" || c.Port != "587" || c.User != "new@example.com" || c.From != "trustlink@example.com" || c.Pass != "env-secret-1" {
		t.Fatalf("저장 즉시 적용: host=%s user=%s", c.Host, c.User)
	}
	// 비밀번호를 넣어 저장 → 그 값이 우선, 응답에는 없다. 다시 비워 저장하면 저장해 둔 값 그대로
	w = do(s.apiMailSMTPPut, "PUT", `{"host":"smtp.new.example.com","user":"new@example.com","pass":"file-secret-2","from":"trustlink@example.com"}`)
	if w.Code != 200 || strings.Contains(w.Body.String(), "file-secret") || !strings.Contains(w.Body.String(), `"passFromEnv":false`) {
		t.Fatalf("비밀번호 저장: %s", w.Body.String())
	}
	do(s.apiMailSMTPPut, "PUT", `{"host":"smtp.new.example.com","user":"new@example.com","from":"trustlink@example.com"}`)
	if m.smtpNow().Pass != "file-secret-2" {
		t.Fatal("비밀번호를 비우면 저장해 둔 값을 유지해야 한다")
	}
	if g := do(s.apiMailSMTPGet, "GET", ""); strings.Contains(g.Body.String(), "secret") || !strings.Contains(g.Body.String(), `"hasPass":true`) {
		t.Fatalf("조회에 비밀번호가 나오면 안 된다: %s", g.Body.String())
	}
	// 되돌리기 → 환경변수 값
	if w := do(s.apiMailSMTPDelete, "DELETE", ""); w.Code != 200 || m.smtpNow().Host != "old.example.com" {
		t.Fatalf("되돌리기: %d %+v", w.Code, m.smtpNow().Host)
	}
	// 연결 시험: 닿지 않는 곳이면 ok=false 와 안내(저장은 안 됨)
	w = httptest.NewRecorder()
	s.apiMailSMTPTest(w, httptest.NewRequest("POST", "/api/mail/smtp/test", strings.NewReader(`{"host":"127.0.0.1","port":"1","from":"a@b.co"}`)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":false`) || m.smtpNow().Host != "old.example.com" {
		t.Fatalf("연결 시험: %s", w.Body.String())
	}
}
