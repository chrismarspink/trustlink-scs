package main

// ask_lang.go: "PHP 쓰는 제품?" 처럼 언어·패키지 생태계로 묻는 질문.
// 언어는 구성요소 이름이 아니라서 이름 검색으로는 나오지 않는다. SBOM 구성요소의 purl 종류(pkg:composer/… 등)로 찾는다.

import (
	"fmt"
	"sort"
	"strings"
)

type askLang struct {
	Name  string   // 답에 쓰는 이름
	Keys  []string // 질문의 낱말(소문자, 낱말 전체가 같아야 한다)
	Subs  []string // 낱말로 끊기지 않는 표기(한글·기호) — 들어 있기만 하면 된다
	Types []string // purl 종류
}

var askLangs = []askLang{
	{"PHP(Composer)", []string{"php", "composer"}, []string{"피에이치피"}, []string{"composer"}},
	{"Java(Maven)", []string{"java", "kotlin", "maven", "gradle", "jvm"}, []string{"자바", "코틀린"}, []string{"maven"}},
	{"Python(PyPI)", []string{"python", "pypi", "pip"}, []string{"파이썬"}, []string{"pypi"}},
	{"JavaScript(npm)", []string{"javascript", "js", "typescript", "ts", "node", "nodejs", "node.js", "npm"}, []string{"자바스크립트", "타입스크립트", "노드"}, []string{"npm"}},
	{"Go", []string{"go", "golang"}, []string{"고랭"}, []string{"golang"}},
	{"Ruby(gem)", []string{"ruby", "gem", "rails"}, []string{"루비"}, []string{"gem"}},
	{".NET(NuGet)", []string{"dotnet", "nuget", "csharp"}, []string{".net", "c#", "닷넷"}, []string{"nuget"}},
	{"Rust(Cargo)", []string{"rust", "cargo"}, []string{"러스트"}, []string{"cargo"}},
	{"Swift", []string{"swift", "cocoapods"}, []string{"스위프트"}, []string{"swift", "cocoapods"}},
}

// askLangHit: 질문에 언어·생태계 이름이 있으면 그 항목. "java" 가 "javascript" 에 걸리지 않게 낱말 단위로 본다.
func askLangHit(q string) *askLang {
	lq := strings.ToLower(q)
	words := map[string]bool{}
	for _, w := range askCompRe.FindAllString(lq, -1) {
		words[strings.TrimRight(w, ".")] = true
	}
	for i := range askLangs {
		l := &askLangs[i]
		for _, k := range l.Subs {
			if strings.Contains(lq, k) {
				return l
			}
		}
		for _, k := range l.Keys {
			if words[k] {
				return l
			}
		}
	}
	return nil
}

// purlType: "pkg:composer/a/b@1" → "composer"
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(strings.ToLower(purl), "pkg:")
	if !ok {
		return ""
	}
	t, _, _ := strings.Cut(rest, "/")
	return t
}

func (s *Server) askLanguage(sess Session, l *askLang) *askAnswer {
	a := &askAnswer{Intent: "component", Title: l.Name + " 패키지를 쓰는 제품", Sources: []string{"SBOM 구성요소의 패키지 종류(감시 중인 제품·버전)"}}
	if !s.dtEnabled() {
		a.Lead, a.Sources = "취약점 분석(Dependency-Track)이 꺼져 있어 찾을 수 없습니다.", []string{}
		return a
	}
	type target struct{ name, tag, repo string }
	ts := []target{}
	if n := s.notify; n != nil {
		n.mu.Lock()
		for k, repo := range n.st.Projects {
			if name, tag, ok := strings.Cut(k, "@"); ok && s.askCanRead(sess, repo) {
				ts = append(ts, target{name, tag, repo})
			}
		}
		n.mu.Unlock()
	}
	type hit struct {
		repo, tag string
		n, total  int
		sample    []string
	}
	found := make([]*hit, len(ts))
	parallel(len(ts), dashDTWorkers, func(i int) {
		uuid, err := s.dtLookupProject(ts[i].name, ts[i].tag)
		if err != nil || uuid == "" {
			return
		}
		cs := s.dtComponents(uuid)
		h := &hit{repo: ts[i].repo, tag: ts[i].tag, total: len(cs)}
		for _, c := range cs {
			if !contains(l.Types, purlType(c.Purl)) {
				continue
			}
			h.n++
			if len(h.sample) < 3 {
				h.sample = append(h.sample, c.Name)
			}
		}
		if h.n > 0 {
			found[i] = h
		}
	})
	hits, repos := []*hit{}, map[string]bool{}
	for _, h := range found {
		if h != nil {
			hits = append(hits, h)
			repos[h.repo] = true
		}
	}
	if len(hits) == 0 {
		a.Lead = fmt.Sprintf("%s 패키지가 든 제품을 찾지 못했습니다. 볼 수 있는 제품·버전 %d개의 SBOM 에 pkg:%s 구성요소가 없습니다. SBOM 을 만들 때 그 언어의 패키지 목록이 빠졌을 수도 있습니다.", l.Name, len(ts), l.Types[0])
		return a
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].repo+hits[i].tag > hits[j].repo+hits[j].tag })
	for _, h := range hits {
		if len(a.Rows) >= askMaxRows {
			break
		}
		d := fmt.Sprintf("%s 패키지 %d개(전체 구성요소 %d개) — %s", l.Name, h.n, h.total, strings.Join(h.sample, ", "))
		if h.n > len(h.sample) {
			d += " 등"
		}
		a.Rows = append(a.Rows, askRow{Title: h.repo + ":" + h.tag, Detail: d, Link: artifactLink(h.repo, h.tag)})
		if len(a.facts) < 6 {
			a.facts = append(a.facts, aiFact{ID: fmt.Sprintf("C%d", len(a.facts)+1), Text: h.repo + ":" + h.tag + " — " + d})
		}
	}
	a.More = len(hits) - len(a.Rows)
	a.Lead = fmt.Sprintf("%s 패키지는 제품 %d개의 버전 %d개에 들어 있습니다.", l.Name, len(repos), len(hits))
	a.facts = append([]aiFact{{ID: "F1", Text: a.Lead}}, a.facts...)
	return a
}
