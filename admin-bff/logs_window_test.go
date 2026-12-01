package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 로그 일부만 읽는 두 가지(logTail·logSince)가 줄을 자르지 않고, 최근 줄을 빠뜨리지 않는지.
// 고객 목록·대시보드가 수백 MB 로그를 통째로 훑지 않게 하는 장치라 깨지면 다시 느려진다.

func writeLog(t *testing.T, lines []string) *os.File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "zot.log")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func dlLine(day int, user, repo, tag string) string {
	return fmt.Sprintf(`{"time":"2026-%02d-01T00:00:00.0Z","message":"HTTP API","username":"%s","method":"GET","path":"/v2/%s/manifests/%s","statusCode":200}`,
		day, user, repo, tag)
}

func TestLogTailKeepsNewestDownload(t *testing.T) {
	lines := []string{}
	for i := 0; i < 500; i++ { // 옛 기록 — 잘려 나가도 되는 부분
		lines = append(lines, dlLine(1, "acme1", "products/innopouch", "1.0"))
	}
	lines = append(lines, dlLine(11, "acme1", "products/innopouch", "9.0")) // 최근 기록 — 반드시 남아야 한다
	f := writeLog(t, lines)

	est := downloadEstimates(logTail(f, 4<<10), map[string]string{"acme1": "acme"})
	if got := est["acme"]["products/innopouch"].Tag; got != "9.0" {
		t.Fatalf("최근 다운로드 버전 = %q, 원하는 값 9.0", got)
	}

	// 줄 중간에서 시작하면 안 된다 — 읽은 모든 줄이 '{' 로 시작해야 한다.
	sc := bufio.NewScanner(logTail(f, 4<<10))
	n := 0
	for sc.Scan() {
		if !strings.HasPrefix(sc.Text(), "{") {
			t.Fatalf("줄이 잘렸다: %.40q", sc.Text())
		}
		n++
	}
	if n == 0 || n >= len(lines) {
		t.Fatalf("읽은 줄 수 %d — 끝부분만 읽어야 한다(전체 %d줄)", n, len(lines))
	}
}

func TestLogTailSmallFileReadsAll(t *testing.T) {
	f := writeLog(t, []string{dlLine(3, "acme1", "products/a", "2.0")})
	est := downloadEstimates(logTail(f, 32<<20), map[string]string{"acme1": "acme"})
	if got := est["acme"]["products/a"].Tag; got != "2.0" {
		t.Fatalf("작은 파일은 전부 읽어야 한다 — 받은 값 %q", got)
	}
}

func TestLogSinceSkipsOld(t *testing.T) {
	lines := []string{}
	for i := 0; i < 300; i++ {
		lines = append(lines, dlLine(1, "acme1", "products/a", "1.0"))
	}
	lines = append(lines, dlLine(11, "acme1", "products/a", "9.0"))
	f := writeLog(t, lines)

	since := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	sc := bufio.NewScanner(logSince(f, since))
	got := []string{}
	for sc.Scan() {
		if !strings.HasPrefix(sc.Text(), "{") {
			t.Fatalf("줄이 잘렸다: %.40q", sc.Text())
		}
		got = append(got, sc.Text())
	}
	if len(got) != 1 || !strings.Contains(got[0], "2026-11") {
		t.Fatalf("6월 이후 줄만 나와야 한다 — %d줄", len(got))
	}
}
