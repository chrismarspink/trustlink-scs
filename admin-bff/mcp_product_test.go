package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// 제품 취약점 도구: 있는 제품은 목록과 건수를, 없는 제품은 오류가 아니라 found=false 를 준다.
func TestMcpProductVulns(t *testing.T) {
	s := mcpServer(t)
	tok, _ := mcpNewToken(t, s, askAdmin)
	if _, body := mcpDo(s, tok, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); !strings.Contains(body, "trustlink_product_vulns") {
		t.Fatalf("도구 목록에 없음: %s", body)
	}
	type res struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct{ Text string }
			SC      struct {
				Found   bool
				Product string
				Version string
				Vulns   []map[string]any
				Counts  map[string]int
			} `json:"structuredContent"`
		}
	}
	call := func(args string) res {
		_, body := mcpDo(s, tok, mcpCallReq("trustlink_product_vulns", args))
		var r res
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatalf("답 해석: %v %s", err, body)
		}
		return r
	}
	r := call(`{"product":"prod","version":"2.0"}`)
	if r.Result.IsError || !r.Result.SC.Found || r.Result.SC.Version != "2.0" || len(r.Result.Content) == 0 {
		t.Fatalf("있는 제품: %+v", r.Result)
	}
	n := 0
	for _, c := range []string{"critical", "high", "medium", "low"} {
		n += r.Result.SC.Counts[c]
	}
	if len(r.Result.SC.Vulns) == 0 || n > len(r.Result.SC.Vulns) {
		t.Errorf("목록 %d건, 등급 합 %d", len(r.Result.SC.Vulns), n)
	}
	for _, v := range r.Result.SC.Vulns {
		if v["id"] == "" || v["state"] == "" || v["severity"] == nil {
			t.Errorf("빠진 칸: %+v", v)
		}
	}
	if r := call(`{"product":"prod"}`); !r.Result.SC.Found || r.Result.SC.Version == "" {
		t.Errorf("버전을 빼면 최신: %+v", r.Result.SC)
	}
	if r := call(`{"product":"없는제품"}`); r.Result.IsError || r.Result.SC.Found {
		t.Errorf("없는 제품은 found=false: %+v", r.Result)
	}
	if r := call(`{"product":""}`); !r.Result.IsError {
		t.Errorf("빈 이름은 입력 오류")
	}
}
