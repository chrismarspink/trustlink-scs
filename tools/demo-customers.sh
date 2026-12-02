#!/usr/bin/env bash
# 시연용 고객을 고객 등록부에 넣는다 — 영향 지도(규제 영향)에 고객이 나오도록 국가·업종을 골고루 채운다.
#   · 이름이 같은 고객이 이미 있으면 건너뛴다(기존 고객은 건드리지 않는다). 여러 번 돌려도 된다.
#   · 담당자(메일 주소)는 넣지 않는다 — 이 고객들에게는 통지 메일이 나가지 않는다.
#   · 제품은 서버에 있는 제품 가운데 앞의 두 개(REPOS 로 지정 가능)의 가장 높은 버전을 "운영"으로 적는다.
#   · 회사 이름은 모두 지어낸 것이다.
# 사용: BFF=http://<서버>:28080 ADMIN=<관리자> ADMIN_PW='…' bash tools/demo-customers.sh
# 필요: curl, python3
set -euo pipefail
BFF="${BFF:-http://trustlink:28080}"
ADMIN="${ADMIN:-admin1}"; ADMIN_PW="${ADMIN_PW:?ADMIN_PW}"
REPOS="${REPOS:-}"   # 쉼표로 구분한 제품(repo). 비우면 서버 목록에서 고른다
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
JAR="$WORK/admin.jar"; JSONH='Content-Type: application/json'

kc_login() { # $1 jar  $2 시작 URL  $3 user  $4 pw
  local html action
  html=$(curl -s -c "$1" -b "$1" -L "$2")
  action=$(printf '%s' "$html" | grep -oE 'action="[^"]*login-actions/authenticate[^"]*"' | head -1 | sed -E 's/^action="//; s/"$//; s/&amp;/\&/g')
  [ -n "$action" ] || { echo "로그인 폼 없음($3)" >&2; return 1; }
  curl -s -c "$1" -b "$1" -L -o /dev/null --data-urlencode "username=$3" --data-urlencode "password=$4" "$action"
}

kc_login "$JAR" "$BFF/admin/login" "$ADMIN" "$ADMIN_PW"
curl -sf -b "$JAR" "$BFF/api/me" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "admins" in d["groups"]' 2>/dev/null \
  || { echo "로그인 실패 또는 관리자 아님 — 아무것도 바꾸지 않았습니다" >&2; exit 1; }
curl -sf -b "$JAR" "$BFF/api/customers" > "$WORK/cust.json"
curl -sf -b "$JAR" "$BFF/api/repos" > "$WORK/repos.json"

python3 - "$WORK" "$REPOS" > "$WORK/new.jsonl" <<'PY'
import json, re, sys
work, want = sys.argv[1], [r for r in sys.argv[2].split(",") if r]
have = {c["name"] for c in json.load(open(work + "/cust.json"))["customers"]}
repos = json.load(open(work + "/repos.json"))
def key(t): return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", t)]
usable = []
for r in repos:
    tags = [t for t in (r.get("tags") or []) if t != "latest" and not t.startswith("sha256-")]
    if tags and (not want or r["repo"] in want):
        usable.append((r["repo"], sorted(tags, key=key)[-1]))
usable = usable[:2] if not want else usable
# 이름 · 업종 · 국가 · 언어 — 규제 지역(미국·유럽·일본·한국·영국·인도)과 업종(방산·공공·의료·금융·제조)을 고루
demo = [
    ("한빛 디펜스 (시연)", "방산", "미국", "ko"),
    ("Northwind Federal (demo)", "공공", "미국", "en"),
    ("MediCore US (demo)", "의료", "미국", "en"),
    ("Rhein Systems (demo)", "제조", "독일", "en"),
    ("사쿠라 테크 (시연)", "제조", "일본", "ko"),
    ("새솔 공공기관 (시연)", "공공", "한국", "ko"),
    ("미래 금융 (시연)", "금융", "한국", "ko"),
    ("Albion Devices (demo)", "제조", "영국", "en"),
    ("Indus Infra (demo)", "공공", "인도", "en"),
]
for i, (name, ind, country, lang) in enumerate(demo):
    if name in have:
        print("건너뜀(이미 있음): " + name, file=sys.stderr)
        continue
    usages = [{"repo": repo, "installs": [{"tag": tag, "env": "운영", "qty": 1}], "notifyLevel": "high"} for repo, tag in usable[: 1 + i % 2]]
    print(json.dumps({"name": name, "industry": ind, "country": country, "lang": lang, "contacts": [], "usages": usages,
                      "memo": "시연용 고객(지어낸 회사). tools/demo-customers.sh 로 넣음."}, ensure_ascii=False))
if not usable:
    print("제품이 없어 고객만 넣습니다(영향 지도에 제품은 나오지 않습니다)", file=sys.stderr)
PY

n=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  if curl -sf -o /dev/null -b "$JAR" -H "$JSONH" -d "$line" "$BFF/api/customers"; then
    n=$((n+1)); printf '%s' "$line" | python3 -c 'import json,sys; c=json.load(sys.stdin); print("추가:", c["name"], "·", c["industry"], "·", c["country"], "· 제품", len(c["usages"]))'
  else
    echo "실패: $line" >&2
  fi
done < "$WORK/new.jsonl"
echo "고객 $n곳 추가. 확인: $BFF/impact (규제 영향)"
