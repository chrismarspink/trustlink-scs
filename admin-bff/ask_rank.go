package main

// ask_rank.go: 순위를 묻는 질문과 고객 이름의 일부로 묻는 질문.
//   "가장 critical 한 취약점이 뭐지?"  → 등급·실제 악용 순으로 취약점 목록
//   "취약점 가장 많은 우리 제품?"      → 취약점 수 순으로 제품 목록
//   "LIG 가 쓰는 제품은?"              → 고객 이름의 첫 낱말만으로도 그 고객을 찾는다(관리자)

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	askWorstRe = regexp.MustCompile(`(?i)critical|크리티컬|심각|치명|위험한|위험도|높은 ?등급`)
	askMostRe  = regexp.MustCompile(`가장 ?많|제일 ?많|많은 ?순|최다|많은 (우리 ?)?제품|취약한 (우리 ?)?제품`)
)

var askSevKo = map[string]string{"CRITICAL": "치명", "HIGH": "높음", "MEDIUM": "보통", "LOW": "낮음"}

// 가장 심각한 취약점 — 실제 악용, 등급, 걸린 버전 수 순
func (s *Server) askTopVulns(sess Session) *askAnswer {
	a := &askAnswer{Intent: "urgent", Title: "가장 심각한 취약점", Sources: []string{"취약점 분석(권한이 있는 제품·버전)", "내부 취약점 DB(KEV)"}}
	s.vexQueueRows(false)
	kev, _, _ := kevIndex()
	type top struct {
		id, sev, comp        string
		kev                  bool
		repos, tags, pending int
	}
	tops := []top{}
	vexQueueCache.Lock()
	for id, hits := range vexQueueCache.idx {
		t, repos := top{id: id}, map[string]bool{}
		for _, h := range hits {
			if !s.askCanRead(sess, h.Repo) {
				continue
			}
			repos[h.Repo] = true
			t.tags++
			if pendingState(strings.ToUpper(h.State)) {
				t.pending++
			}
			if t.sev == "" || severityRank(h.Severity) < severityRank(t.sev) {
				t.sev = h.Severity
			}
			if t.comp == "" {
				t.comp = h.Component
			}
		}
		if t.tags == 0 {
			continue
		}
		_, t.kev = kev[id]
		t.repos = len(repos)
		tops = append(tops, t)
	}
	vexQueueCache.Unlock()
	if len(tops) == 0 {
		a.Lead = "권한이 있는 제품에서 발견된 취약점이 없습니다."
		return a
	}
	sort.Slice(tops, func(i, j int) bool {
		x, y := tops[i], tops[j]
		if x.kev != y.kev {
			return x.kev
		}
		if severityRank(x.sev) != severityRank(y.sev) {
			return severityRank(x.sev) < severityRank(y.sev)
		}
		if x.tags != y.tags {
			return x.tags > y.tags
		}
		return x.id < y.id
	})
	nKev, nCrit := 0, 0
	for _, t := range tops {
		if t.kev {
			nKev++
		}
		if t.sev == "CRITICAL" {
			nCrit++
		}
		if len(a.Rows) >= askMaxRows {
			continue
		}
		d := firstNonEmpty(askSevKo[t.sev], t.sev, "등급 없음")
		tone := "warn"
		if t.kev {
			d += " · 실제 악용 확인"
		}
		if t.kev || t.sev == "CRITICAL" {
			tone = "crit"
		}
		d += fmt.Sprintf(" · %s · 제품 %d개, 버전 %d개 · 판단 대기 %d건", t.comp, t.repos, t.tags, t.pending)
		a.Rows = append(a.Rows, askRow{Title: t.id, Detail: d, Link: "/impact?vuln=" + t.id, Tone: tone})
		if len(a.facts) < 6 {
			a.facts = append(a.facts, aiFact{ID: fmt.Sprintf("F%d", len(a.facts)+1), Text: t.id + " — " + d})
		}
	}
	a.More = len(tops) - len(a.Rows)
	f := tops[0]
	a.Lead = fmt.Sprintf("가장 심각한 것은 %s 입니다(%s). 전체 %d종 가운데 치명 등급 %d종, 실제 악용이 확인된 것 %d종입니다. 실제 악용, 등급, 걸린 버전 수 순으로 늘어놓았습니다.",
		f.id, strings.SplitN(a.Rows[0].Detail, " · 제품", 2)[0], len(tops), nCrit, nKev)
	return a
}

// 취약점이 많은 제품 순 — 제품마다 취약점이 가장 많은 버전으로 견준다(버전끼리 더하면 같은 취약점을 여러 번 센다)
func (s *Server) askRank(sess Session) *askAnswer {
	a := &askAnswer{Intent: "status", Title: "취약점이 많은 제품", Sources: []string{"취약점 분석(권한이 있는 제품·버전)"}}
	best, vers := map[string]vexQueueRow{}, map[string]int{}
	for _, r := range s.askVisibleRows(sess) {
		vers[r.Repo]++
		if b, ok := best[r.Repo]; !ok || r.Total > b.Total {
			best[r.Repo] = r
		}
	}
	if len(best) == 0 {
		a.Lead = "권한이 있는 제품 가운데 분석된 것이 없습니다."
		return a
	}
	rows := make([]vexQueueRow, 0, len(best))
	for _, r := range best {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Total != rows[j].Total {
			return rows[i].Total > rows[j].Total
		}
		return rows[i].Repo < rows[j].Repo
	})
	for _, r := range rows {
		if len(a.Rows) >= askMaxRows {
			break
		}
		d := fmt.Sprintf("버전 %s 에 %d건(판단 대기 %d · 실제 악용 %d · 치명 %d) · 분석된 버전 %d개", r.Tag, r.Total, r.Pending, r.PendKEV, r.PendCrit, vers[r.Repo])
		tone := "warn"
		if r.PendKEV > 0 {
			tone = "crit"
		} else if r.Total == 0 {
			tone = "ok"
		}
		a.Rows = append(a.Rows, askRow{Title: r.Repo, Detail: d, Link: artifactLink(r.Repo, r.Tag), Tone: tone})
		if len(a.facts) < 6 {
			a.facts = append(a.facts, aiFact{ID: fmt.Sprintf("F%d", len(a.facts)+1), Text: r.Repo + " — " + d})
		}
	}
	a.More = len(rows) - len(a.Rows)
	a.Lead = fmt.Sprintf("취약점이 가장 많은 제품은 %s 입니다(버전 %s 에 %d건). 제품마다 취약점이 가장 많은 버전으로 견줬습니다.", rows[0].Repo, rows[0].Tag, rows[0].Total)
	return a
}

// custHit: 질문에 든 고객. 이름 전체가 있으면 그 고객, 없으면 이름의 첫 낱말("LIG 넥스원" 의 "LIG")이 질문에 있는 고객.
// 첫 낱말이 여러 고객에 걸리면 고르지 않는다(nil).
func custHit(q string, cs []Customer) *Customer {
	lq := strings.ToLower(q)
	var full *Customer
	for i, c := range cs {
		if len([]rune(c.Name)) >= 2 && strings.Contains(lq, strings.ToLower(c.Name)) && (full == nil || len(c.Name) > len(full.Name)) {
			full = &cs[i]
		}
	}
	if full != nil {
		return full
	}
	var hit *Customer
	for i, c := range cs {
		w := ""
		if f := strings.FieldsFunc(strings.ToLower(c.Name), func(r rune) bool { return r == ' ' || r == '(' || r == ')' || r == ',' }); len(f) > 0 {
			w = f[0]
		}
		if len([]rune(w)) < 2 || !askWordIn(lq, w) {
			continue
		}
		if hit != nil {
			return nil
		}
		hit = &cs[i]
	}
	return hit
}

// askWordIn: 영문·숫자 낱말은 앞뒤가 영문·숫자가 아닐 때만(“lig” 가 “light” 에 걸리지 않게), 한글 낱말은 들어 있기만 하면.
func askWordIn(lq, w string) bool {
	alnum := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
	for from := 0; ; {
		i := strings.Index(lq[from:], w)
		if i < 0 {
			return false
		}
		i += from
		j := i + len(w)
		if !alnum(w[0]) || !alnum(w[len(w)-1]) || (i == 0 || !alnum(lq[i-1])) && (j == len(lq) || !alnum(lq[j])) {
			return true
		}
		from = i + 1
	}
}
