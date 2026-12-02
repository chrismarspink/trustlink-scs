package main

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// MCP 도구 trustlink_product_vulns — 제품 한 버전의 취약점 목록을 기계가 읽는 모양으로 준다(조회 전용).
// 다른 시스템(N2SF 등)이 자기 BOM 의 제품을 TrustLink 의 분석 결과와 맞대는 데 쓴다. 토큰 주인이 읽을 수 있는 제품만 답한다.

var mcpProductTool = mcpTool{"trustlink_product_vulns", "제품 버전의 취약점 목록",
	"제품 이름(과 버전)으로 그 버전의 취약점 목록을 JSON 으로 준다. 등급, CVSS, 실제 악용(KEV) 여부, EPSS, 구성요소, 판단 상태, 수정 버전이 들어 있다. version 을 빼면 가장 최근에 분석한 버전이다. 제품이 없거나 볼 권한이 없으면 found=false 다.",
	mcpSchema(map[string]any{
		"product": map[string]any{"type": "string", "description": "제품 이름 또는 저장소 경로. 예: innopouch, products/innopouch"},
		"version": map[string]any{"type": "string", "description": "버전(태그). 비우면 최신"},
	}, "product"), mcpReadOnly}

func init() { mcpTools = append(mcpTools, mcpProductTool) }

type mcpVulnFinding struct {
	Component struct {
		Name    string `json:"name"`
		Group   string `json:"group"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"component"`
	Vulnerability struct {
		VulnID          string   `json:"vulnId"`
		Source          string   `json:"source"`
		Severity        string   `json:"severity"`
		CvssV3BaseScore *float64 `json:"cvssV3BaseScore"`
		EpssScore       *float64 `json:"epssScore"`
		Aliases         []struct {
			CveID  string `json:"cveId"`
			GhsaID string `json:"ghsaId"`
		} `json:"aliases"`
	} `json:"vulnerability"`
	Analysis struct {
		State        string `json:"state"`
		IsSuppressed bool   `json:"isSuppressed"`
	} `json:"analysis"`
}

var mcpSevRank = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

// mcpProductVulns: (구조화된 답, 사람이 읽는 글, 입력 오류)
func (s *Server) mcpProductVulns(sess Session, product, version, base string) (map[string]any, string, string) {
	product = strings.Trim(strings.TrimSpace(product), "/")
	if product == "" {
		return nil, "", "product 에 제품 이름을 적어 주세요"
	}
	if !s.dtEnabled() {
		return nil, "", "취약점 분석(Dependency-Track)이 꺼져 있어 답할 수 없습니다"
	}
	// 감시 중인 "이름@버전" → 저장소 가운데 이름이 맞고 토큰 주인이 읽을 수 있는 것
	type cand struct {
		repo, tag, uuid string
		imported        int64
	}
	var cands []cand
	if n := s.notify; n != nil {
		n.mu.Lock()
		for k, repo := range n.st.Projects {
			name, tag, ok := strings.Cut(k, "@")
			if ok && (strings.EqualFold(name, product) || strings.EqualFold(repo, product)) && (version == "" || tag == version) {
				cands = append(cands, cand{repo: repo, tag: tag})
			}
		}
		n.mu.Unlock()
	}
	var pick *cand
	for i := range cands {
		c := &cands[i]
		if !s.askCanRead(sess, c.repo) {
			continue
		}
		uuid, err := s.dtLookupProject(path.Base(c.repo), c.tag)
		if err != nil || uuid == "" {
			continue
		}
		c.uuid = uuid
		if v, ok := dtImported.Load(uuid); ok {
			c.imported, _ = v.(int64)
		}
		if pick == nil || c.imported > pick.imported || (c.imported == pick.imported && c.repo+c.tag > pick.repo+pick.tag) {
			pick = c
		}
	}
	if pick == nil {
		out := map[string]any{"found": false, "product": product}
		if version != "" {
			out["version"] = version
		}
		return out, "'" + product + "' 제품을 TrustLink 에서 찾지 못했습니다(등록되지 않았거나, 분석 전이거나, 볼 권한이 없습니다).", ""
	}
	raw, err := s.dtFindings(pick.uuid)
	if err != nil {
		return nil, "", "취약점 목록을 받지 못했습니다: " + truncate(err.Error(), 120)
	}
	var fs []mcpVulnFinding
	_ = json.Unmarshal(raw, &fs)
	kev, _, kevOK := kevIndex()
	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "kev": 0}
	vulns := []map[string]any{}
	link := base + artifactLink(pick.repo, pick.tag)
	for _, f := range fs {
		if f.Analysis.IsSuppressed {
			continue
		}
		id := strings.ToUpper(f.Vulnerability.VulnID)
		ids, aliases := []string{id}, []string{}
		for _, a := range f.Vulnerability.Aliases {
			for _, x := range []string{strings.ToUpper(a.CveID), strings.ToUpper(a.GhsaID)} {
				if x != "" && !inList(x, ids) {
					ids = append(ids, x)
					aliases = append(aliases, x)
				}
			}
		}
		isKev := false
		for _, x := range ids {
			if _, ok := kev[x]; ok {
				isKev = true
			}
		}
		sev := strings.ToUpper(f.Vulnerability.Severity)
		state := strings.ToUpper(f.Analysis.State)
		if state == "" {
			state = "NOT_SET"
		}
		v := map[string]any{"id": id, "aliases": aliases, "severity": sev, "kev": isKev, "state": state, "link": link,
			"component": strings.TrimPrefix(f.Component.Group+"/"+f.Component.Name, "/"), "component_version": f.Component.Version, "purl": f.Component.Purl}
		if f.Vulnerability.CvssV3BaseScore != nil {
			v["cvss"] = *f.Vulnerability.CvssV3BaseScore
		}
		if f.Vulnerability.EpssScore != nil {
			v["epss"] = *f.Vulnerability.EpssScore
		}
		if r := osvLookup(f.Component.Purl, f.Component.Version, ids); r.Target != "" {
			v["fixed_in"] = r.Target
		}
		if k := strings.ToLower(sev); k == "critical" || k == "high" || k == "medium" || k == "low" {
			counts[k]++
		}
		if isKev {
			counts["kev"]++
		}
		vulns = append(vulns, v)
	}
	rank := func(v map[string]any) int {
		r, ok := mcpSevRank[v["severity"].(string)]
		if !ok {
			r = 4
		}
		if v["kev"].(bool) {
			r -= 10
		}
		return r
	}
	sort.SliceStable(vulns, func(i, j int) bool {
		if a, b := rank(vulns[i]), rank(vulns[j]); a != b {
			return a < b
		}
		return vulns[i]["id"].(string) < vulns[j]["id"].(string)
	})
	sources := []string{"Dependency-Track", "OSV"}
	if kevOK {
		sources = append(sources, "KEV")
	}
	out := map[string]any{"found": true, "product": path.Base(pick.repo), "repo": pick.repo, "version": pick.tag, "sources": sources,
		"vulns": vulns, "counts": counts, "link": link, "demo": isDemoRepo(pick.repo)}
	if pick.imported > 0 {
		out["analyzed_at"] = time.UnixMilli(pick.imported).UTC().Format(time.RFC3339)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s:%s 취약점 %d건\n\n치명 %d · 높음 %d · 보통 %d · 낮음 %d · 실제 악용(KEV) %d\n", pick.repo, pick.tag, len(vulns),
		counts["critical"], counts["high"], counts["medium"], counts["low"], counts["kev"])
	for i, v := range vulns {
		if i == 20 {
			fmt.Fprintf(&b, "\n- 그 밖에 %d건이 더 있습니다.", len(vulns)-20)
			break
		}
		fmt.Fprintf(&b, "\n- %s [%s] %s %s", v["id"], v["severity"], v["component"], v["component_version"])
		if v["kev"].(bool) {
			b.WriteString(" · 실제 악용")
		}
		if fx, ok := v["fixed_in"]; ok {
			fmt.Fprintf(&b, " · 수정 버전 %s", fx)
		}
	}
	b.WriteString("\n\n화면: " + link + "\n출처: " + strings.Join(sources, " · "))
	return out, b.String(), ""
}
