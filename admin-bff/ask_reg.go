package main

// ask_reg.go: 공급망 규제를 묻는 질문 — 규제 카탈로그(사람이 관리하는 기록)에서 답한다.
//   "CMMC 가 뭐야?"            → 그 규제의 범위·구속력·상태·요구사항
//   "미국 규제 뭐가 있어?"      → 그 지역의 규제 목록
//   "규제 대응 어떻게 해?"      → TrustLink 에서 규제에 대응하는 순서
// 답은 카탈로그에 적힌 내용 그대로다. 법률 자문이 아니며 원문 확인이 필요하다는 점을 함께 알린다.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	askRegQRe     = regexp.MustCompile(`규제|법규|법령|컴플라이언스|인증 ?기준|수출 ?요건`)
	askRegAcroRe  = regexp.MustCompile(`[A-Z][A-Z0-9]+(?:-[A-Z0-9]+)*`)
	askRegStop    = map[string]bool{"SBOM": true, "VEX": true, "EU": true, "CE": true, "SW": true, "IOT": true, "CFR": true, "ICT": true, "JIS": true, "OMB": true, "DA": true, "RED": true, "US": true, "FD": true, "II": true}
	askRegRegions = []struct{ key, region string }{{"미국", "US"}, {"유럽", "EU"}, {"eu", "EU"}, {"일본", "JP"}, {"한국", "KR"}, {"국내", "KR"}, {"영국", "UK"}, {"인도", "IN"}}
)

// regAliases: 질문에서 그 규제를 가리키는 낱말(소문자). ID 뒷부분(us-cmmc → cmmc)과 이름 속 대문자 약어.
func regAliases(r *regulation) []string {
	out := []string{}
	if _, tail, ok := strings.Cut(r.ID, "-"); ok && len(tail) >= 3 {
		out = append(out, tail)
	}
	for _, a := range askRegAcroRe.FindAllString(r.Name+" "+r.NameKo, -1) {
		if len(a) >= 3 && !askRegStop[a] {
			out = append(out, strings.ToLower(a))
			if head, _, ok := strings.Cut(a, "-"); ok && len(head) >= 4 {
				out = append(out, strings.ToLower(head))
			}
		}
	}
	return out
}

// askRegMatch: 질문이 가리키는 규제들. ID 가 낱말과 같은 것을 앞에 둔다.
func askRegMatch(q string, regs []regulation) []*regulation {
	lq := strings.ToLower(q)
	words := map[string]bool{}
	for _, w := range askCompRe.FindAllString(lq, -1) {
		words[strings.TrimRight(w, ".")] = true
	}
	flat := strings.ReplaceAll(lq, " ", "")
	exact, rest := []*regulation{}, []*regulation{}
	for i := range regs {
		r := &regs[i]
		_, tail, _ := strings.Cut(r.ID, "-")
		hit := false
		for _, a := range regAliases(r) {
			if words[a] {
				hit = true
			}
		}
		// 한글 이름의 앞부분("정보통신망법 — …" → "정보통신망법")이 질문에 그대로 있을 때
		ko, _, _ := strings.Cut(r.NameKo, " — ")
		ko, _, _ = strings.Cut(ko, "(")
		if ko = strings.ReplaceAll(strings.ToLower(ko), " ", ""); len([]rune(ko)) >= 4 && strings.Contains(flat, ko) {
			hit = true
		}
		switch {
		case hit && words[tail]:
			exact = append(exact, r)
		case hit:
			rest = append(rest, r)
		}
	}
	return append(exact, rest...)
}

const askRegCaveat = "카탈로그에 적힌 내용이며 법률 자문이 아닙니다. 적용 여부는 원문과 담당자 확인이 필요합니다."

// askReg: 규제 질문이면 답, 아니면 nil.
func (s *Server) askReg(sess Session, q string) *askAnswer {
	regMu.Lock()
	c, err := loadCatalog()
	regMu.Unlock()
	if err != nil || c == nil {
		return nil
	}
	admin := contains(sess.Groups, "admins")
	page := "/docs/regs"
	if admin {
		page = "/admin/regs"
	}
	src := "규제 카탈로그(" + c.Version + ")"
	if ms := askRegMatch(q, c.Regulations); len(ms) == 1 || len(ms) > 1 && pickWord(q, ms[0]) != "" {
		return askRegOne(ms[0], src, page)
	} else if len(ms) > 1 {
		return askRegList("질문과 관련된 규제", ms, src, page)
	}
	if !askRegQRe.MatchString(q) {
		return nil
	}
	lq := strings.ToLower(q)
	for _, rg := range askRegRegions { // 지역을 물었을 때
		if strings.Contains(lq, rg.key) {
			ms := []*regulation{}
			for i := range c.Regulations {
				if c.Regulations[i].Region == rg.region {
					ms = append(ms, &c.Regulations[i])
				}
			}
			if len(ms) > 0 {
				return askRegList(regRegionKo[rg.region]+" 공급망 규제", ms, src, page)
			}
		}
	}
	return askRegHelp(admin, len(c.Regulations))
}

// pickWord: 질문에서 그 규제의 ID 뒷부분과 같은 낱말(없으면 빈 문자열).
func pickWord(q string, r *regulation) string {
	_, tail, _ := strings.Cut(r.ID, "-")
	for _, w := range askCompRe.FindAllString(strings.ToLower(q), -1) {
		if strings.TrimRight(w, ".") == tail {
			return tail
		}
	}
	return ""
}

func askRegOne(r *regulation, src, page string) *askAnswer {
	a := &askAnswer{Intent: "reg", Title: r.NameKo, Sources: []string{src}}
	auto := 0
	for _, q := range r.Requirements {
		if len(q.Evidence) > 0 {
			auto++
		}
	}
	a.Lead = fmt.Sprintf("%s — %s. 구속력: %s. 상태: %s. 요구사항 %d개 중 %d개는 TrustLink 가 릴리스 증빙으로 자동 점검합니다. %s",
		r.NameKo, truncate(r.Scope, 160), r.Binding, r.Status, len(r.Requirements), auto, askRegCaveat)
	a.facts = []aiFact{{ID: "R1", Text: fmt.Sprintf("%s(%s) · 주관 %s · 구속력 %s · 상태 %s · 범위 %s", r.NameKo, r.Name, r.Authority, r.Binding, r.Status, truncate(r.Scope, 200))}}
	for _, q := range r.Requirements {
		d := truncate(q.Text, 140)
		if len(q.Evidence) == 0 {
			d += " (자동 점검 없음 — 사람이 확인)"
		}
		a.Rows = append(a.Rows, askRow{Title: strings.TrimSpace(q.Clause + " " + q.Title), Detail: d, Link: page})
		a.facts = append(a.facts, aiFact{ID: fmt.Sprintf("R%d", len(a.facts)+1), Text: "요구사항 " + strings.TrimSpace(q.Clause+" "+q.Title) + ": " + truncate(q.Text, 200)})
	}
	for _, d := range r.Dates {
		a.Rows = append(a.Rows, askRow{Title: "일정 " + d.Date, Detail: d.Label})
		a.facts = append(a.facts, aiFact{ID: fmt.Sprintf("R%d", len(a.facts)+1), Text: "일정 " + d.Date + ": " + d.Label})
	}
	for _, sr := range r.Sources {
		if sr.URL != "" {
			a.Rows = append(a.Rows, askRow{Title: "원문 — " + sr.Title, Detail: sr.URL, Link: sr.URL})
		}
		a.Sources = append(a.Sources, sr.Title)
	}
	if r.Verified {
		a.Sources[0] += " · 담당자 확인 " + r.VerifiedAt
	} else {
		a.Sources[0] += " · 담당자 확인 전"
	}
	if len(a.Rows) > askMaxRows {
		a.More, a.Rows = len(a.Rows)-askMaxRows, a.Rows[:askMaxRows]
	}
	return a
}

func askRegList(title string, ms []*regulation, src, page string) *askAnswer {
	a := &askAnswer{Intent: "reg", Title: title, Sources: []string{src}}
	sort.SliceStable(ms, func(i, j int) bool { return regionOrder[ms[i].Region] < regionOrder[ms[j].Region] })
	for _, r := range ms {
		if len(a.Rows) < askMaxRows {
			d := r.Binding + " · " + r.Status
			a.Rows = append(a.Rows, askRow{Title: r.NameKo, Detail: d, Link: page})
			a.facts = append(a.facts, aiFact{ID: fmt.Sprintf("R%d", len(a.facts)+1), Text: r.NameKo + " — " + d})
		}
	}
	a.More = len(ms) - len(a.Rows)
	a.Lead = fmt.Sprintf("%s %d개가 카탈로그에 있습니다. 규제 이름을 넣어 물으면 요구사항까지 답합니다. %s", title, len(ms), askRegCaveat)
	return a
}

// 규제 대응 순서 — 화면: 문서 › 규제 대응(/docs/regs)
func askRegHelp(admin bool, n int) *askAnswer {
	a := &askAnswer{Intent: "howto", Title: "공급망 규제 대응 순서", Sources: []string{"TrustLink 도움말(문서 › 규제 대응)"},
		Lead: fmt.Sprintf("TrustLink 는 규제 %d개를 카탈로그로 관리하고, 고객의 수출 시장에 걸리는 규제를 찾아 릴리스 증빙을 점검한 뒤 보고서로 냅니다. 순서는 아래와 같습니다. 법률 자문은 아닙니다.", n)}
	rows := []askRow{
		{Title: "1. 고객의 시장을 적는다", Detail: "고객 › 고객 등록부에서 국가·업종을 넣으면 그 고객에 걸리는 규제가 정해집니다.", Link: "/admin/customers"},
		{Title: "2. 어떤 규제가 걸리는지 본다", Detail: "취약점·규제 › 영향 지도에서 규제 → 제품 → 고객으로 이어지는 모습을 봅니다.", Link: "/impact"},
		{Title: "3. 규제 내용을 확인한다", Detail: "취약점·규제 › 규제 카탈로그에서 요구사항·일정·원문을 보고 담당자가 확인 표시를 합니다.", Link: "/admin/regs"},
		{Title: "4. 증빙을 점검한다", Detail: "제품 버전마다 SBOM·서명·VEX·취약점 판단이 요구사항을 채우는지 자동으로 점검합니다. 자동 점검이 없는 요구사항(예: CMMC)은 사람이 확인합니다."},
		{Title: "5. 보고서를 낸다", Detail: "보낸 것 › 보고서에서 지역·읽는 사람·제품을 골라 만듭니다. '미국 수출 규제 보고서 만들어 줘'처럼 시켜도 됩니다.", Link: "/admin/reports"},
		{Title: "6. 새 규제·개정을 따라간다", Detail: "새로 찾은 규제 후보는 승인 대기함에 올라오고, 채택하거나 무시합니다.", Link: "/admin/inbox"},
		{Title: "자세한 설명", Detail: "문서 › 규제 대응", Link: "/docs/regs"},
	}
	for _, r := range rows {
		if !admin && strings.HasPrefix(r.Link, "/admin/") { // 관리자 화면은 관리자에게만 잇는다
			r.Link = ""
		}
		a.Rows = append(a.Rows, r)
		a.facts = append(a.facts, aiFact{ID: fmt.Sprintf("K%d", len(a.facts)+1), Text: r.Title + " — " + r.Detail})
	}
	return a
}
