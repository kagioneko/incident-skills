#!/usr/bin/env bash
# plan_tool.sh の自己テスト
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
P="plugins/incident-skills/skills/incident-containment/scripts/plan_tool.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cp plugins/incident-skills/skills/incident-containment/templates/plan.example.json "$TMP/plan.json"
cd "$TMP" || exit 1
# 例の expires_at は過去の日付（古い計画の再利用を防ぐため）。テストでは1時間後に置き換える
jq --arg e "$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)" '.plan.expires_at = $e' plan.json > plan.tmp && mv plan.tmp plan.json
echo "iptables -A IR_CONTAINMENT_IN -j DROP" > apply.sh
echo "iptables -X IR_CONTAINMENT_IN"        > rollback.sh

PASS=0; FAIL=0
ok(){ echo "  ok   $1"; PASS=$((PASS+1)); }
ng(){ echo "  FAIL $1"; FAIL=$((FAIL+1)); }
expect_pass(){ local l="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$l"; else ng "$l (should pass)"; fi; }
expect_fail(){ local l="$1"; shift; if "$@" >/dev/null 2>&1; then ng "$l (should fail)"; else ok "$l"; fi; }

PT="$OLDPWD/$P"
bash "$PT" seal plan.json --exec apply.sh --rollback rollback.sh >/dev/null
ID="$(bash "$PT" id plan.json)"

expect_pass "valid plan verifies"        bash "$PT" verify plan.json --plan-id "$ID" --exec apply.sh --rollback rollback.sh
expect_fail "wrong plan-id rejected"     bash "$PT" verify plan.json --plan-id deadbeef
# --for-apply: 未承認・片方のスクリプト省略を拒否、承認済み＋両方一致なら通す
expect_fail "for-apply rejects proposed"  bash "$PT" verify plan.json --plan-id "$ID" --exec apply.sh --rollback rollback.sh --for-apply
jq '.lifecycle.status = "approved"' plan.json > appr.json
expect_pass "for-apply accepts approved"  bash "$PT" verify appr.json --plan-id "$ID" --exec apply.sh --rollback rollback.sh --for-apply
expect_fail "for-apply needs --exec"      bash "$PT" verify appr.json --plan-id "$ID" --rollback rollback.sh --for-apply
expect_fail "for-apply needs --rollback"  bash "$PT" verify appr.json --plan-id "$ID" --exec apply.sh --for-apply
expect_fail "for-apply needs both"        bash "$PT" verify appr.json --plan-id "$ID" --for-apply
echo "tampered" > rb2.sh
expect_fail "for-apply checks rollback hash" bash "$PT" verify appr.json --plan-id "$ID" --exec apply.sh --rollback rb2.sh --for-apply
vout="$(bash "$PT" verify plan.json --plan-id "$ID" 2>/dev/null)"
if [[ "$vout" == *'提案の検査'* ]]; then ok "proposal mode is labelled"; else ng "proposal mode is labelled"; fi

jq '.plan.level=3' plan.json > mod.json
expect_fail "tampered plan rejected"     bash "$PT" verify mod.json --plan-id "$ID"

cp apply.sh apply.bak; echo "evil" >> apply.sh
expect_fail "swapped exec rejected"      bash "$PT" verify plan.json --plan-id "$ID" --exec apply.sh
mv apply.bak apply.sh

jq '.plan.expires_at="2020-01-01T00:00:00Z"' plan.json > exp.json
expect_fail "expired plan rejected"      bash "$PT" verify exp.json --plan-id "$(bash "$PT" id exp.json)"

jq '.lifecycle.status="executed"' plan.json > ex.json
expect_fail "executed plan rejected"     bash "$PT" verify ex.json --plan-id "$ID"

jq '.plan.preserve_cidrs_v4=[]|.plan.preserve_cidrs_v6=[]|.plan.preserve_interfaces=[]' plan.json > np.json
expect_fail "no preserved route rejected" bash "$PT" verify np.json --plan-id "$(bash "$PT" id np.json)"

# 有効期限が UNIX 時刻 0（1970-01-01）でも期限切れとして拒否すること
jq '.plan.expires_at="1970-01-01T00:00:00Z"' plan.json > epoch.json
expect_fail "epoch expiry rejected"       bash "$PT" verify epoch.json --plan-id "$(bash "$PT" id epoch.json)"
# 有効期限が文字列でなければ拒否すること
jq '.plan.expires_at=0' plan.json > expnum.json
expect_fail "non-string expiry rejected"  bash "$PT" verify expnum.json --plan-id "$(bash "$PT" id expnum.json)"

# 有効期限はタイムゾーン付きの絶対日時だけ（相対表現は検証のたびに期限が延びる）
for e in 'tomorrow' 'next year' '2099-01-01T00:00:00' '2099-13-45T00:00:00Z'; do
    jq --arg e "$e" '.plan.expires_at=$e' plan.json > rel.json
    expect_fail "non-absolute expiry rejected: $e" bash "$PT" verify rel.json --plan-id "$(bash "$PT" id rel.json)"
done
jq --arg e "$(date -u -d '+30 minutes' -Is)" '.plan.expires_at=$e' plan.json > abs.json
expect_pass "date -Is expiry accepted"     bash "$PT" verify abs.json --plan-id "$(bash "$PT" id abs.json)"

# 維持経路は、正しい CIDR / インターフェース名だけを数え、不正な値があれば拒否すること
for keep in '.plan.preserve_cidrs_v4=[null]|.plan.preserve_interfaces=[]' \
            '.plan.preserve_cidrs_v4=["not-a-cidr"]' \
            '.plan.preserve_cidrs_v6=["::::/64"]' \
            '.plan.preserve_interfaces={"a":"tailscale0"}' \
            '.plan.preserve_interfaces=["eth0;id"]' \
            '.plan.preserve_cidrs_v4=[]|.plan.preserve_cidrs_v6=[]|.plan.preserve_interfaces=["."]' \
            '.plan.preserve_cidrs_v4=[]|.plan.preserve_cidrs_v6=[]|.plan.preserve_interfaces=[".."]' \
            '.plan.preserve_interfaces=["tailscale0","."]' \
            '.plan.preserve_interfaces=["tailscale0",".."]' \
            '.plan.preserve_cidrs_v4=[]|.plan.preserve_cidrs_v6=[]|.plan.preserve_interfaces=["aaaaaaaaaaaaaaa+"]' \
            '.plan.preserve_interfaces=["tailscale0","aaaaaaaaaaaaaaa+"]' \
            '.plan.preserve_cidrs_v4=["192.0.2.0/08"]|.plan.preserve_interfaces=[]' \
            '.plan.preserve_cidrs_v4=["192.0.2.0/024"]|.plan.preserve_interfaces=[]' \
            '.plan.preserve_cidrs_v4=["010.1.2.3/32"]|.plan.preserve_interfaces=[]' \
            '.plan.preserve_cidrs_v4=["203.0.113.10/32","192.0.2.0/024"]' \
            '.plan.preserve_cidrs_v6=["2001:db8::/064"]'; do
    jq "$keep" plan.json > keep.json
    expect_fail "invalid preserved route rejected: $keep" bash "$PT" verify keep.json --plan-id "$(bash "$PT" id keep.json)"
done

# ファイル名が "-" や "--help" でも、ファイルの「内容」をハッシュすること
cp plan.json dash.json
printf 'echo apply\n' > ./-; printf 'echo rollback\n' > ./--help
bash "$PT" seal dash.json --exec - --rollback --help < /dev/null >/dev/null 2>&1
DID="$(bash "$PT" id dash.json)"
expect_pass "seal/verify hash file named '-' by content" bash "$PT" verify dash.json --plan-id "$DID" --exec - --rollback --help < /dev/null
printf 'echo evil\n' >> ./-
expect_fail "modified file named '-' rejected"  bash "$PT" verify dash.json --plan-id "$DID" --exec - < /dev/null
printf 'echo evil\n' >> ./--help
expect_fail "modified file named '--help' rejected" bash "$PT" verify dash.json --plan-id "$DID" --rollback --help < /dev/null
rm -f ./- ./--help
# プランのファイル名が "-" でも、標準入力ではなくそのファイルを読むこと
cp plan.json ./-
REF="$(bash "$PT" id plan.json)"
if [ "$(printf '{}\n' | bash "$PT" id -)" = "$REF" ]; then ok "id reads the file named '-'"; else ng "id read stdin for '-'"; fi
if [ "$(printf '{}\n' | bash "$PT" rules - | grep -c "^'ip")" = "$(jq '.plan.rules|length' plan.json)" ]; then ok "rules reads the file named '-'"; else ng "rules read stdin for '-'"; fi
printf '{}\n' | bash "$PT" seal - --exec apply.sh --rollback rollback.sh >/dev/null 2>&1
if [ "$(jq -s 'length == 1 and (.[0].plan.rules | length) > 0' ./-)" = "true" ]; then ok "seal keeps the file named '-' intact"; else ng "seal corrupted the file named '-'"; fi
rm -f ./-
# ファイル名の末尾の改行を落とさないこと（別のファイルを読んだり上書きしたりしない）
# 2つのファイルはルールの件数と記録ハッシュを変えておき、取り違えを確実に見分けられるようにする
cp plan.json nl.json
jq '.plan.level=99 | .plan.rules += [{"chain":"C","action":"DROP"}]
    | .plan.execution_bundle_sha256=("0" * 64) | .plan.rollback_bundle_sha256=("1" * 64)' plan.json > $'nl.json\n'
IA="$(bash "$PT" id nl.json)"; IB="$(bash "$PT" id $'nl.json\n')"
if [ "$IA" != "$IB" ] && [ "$IB" = "$(jq -S -c '.plan' $'nl.json\n' | tr -d '\n' | sha256sum | awk '{print $1}')" ]; then ok "id targets the newline-suffixed file"; else ng "id read the wrong file for a newline-suffixed name"; fi
if [ "$(bash "$PT" rules $'nl.json\n' | grep -c "^'ip")" = "$(jq '.plan.rules|length' $'nl.json\n')" ]; then ok "rules targets the newline-suffixed file"; else ng "rules read the wrong file"; fi
expect_fail "verify does not fall back to the other file" bash "$PT" verify $'nl.json\n' --plan-id "$IA"
SA="$(sha256sum < nl.json)"
bash "$PT" seal $'nl.json\n' --exec apply.sh --rollback rollback.sh >/dev/null 2>&1
EH="$(sha256sum < apply.sh | awk '{print $1}')"; RH="$(sha256sum < rollback.sh | awk '{print $1}')"
if [ "$SA" = "$(sha256sum < nl.json)" ] \
   && [ "$(jq -r '.plan.execution_bundle_sha256' $'nl.json\n')" = "$EH" ] \
   && [ "$(jq -r '.plan.rollback_bundle_sha256' $'nl.json\n')" = "$RH" ]; then
    ok "seal writes only the newline-suffixed file"
else
    ng "seal modified the wrong file"
fi
rm -f nl.json $'nl.json\n'
# status は文字列全体で一致させること
jq '.lifecycle.status="approved\n"' plan.json > stnl.json
expect_fail "status with trailing newline rejected" bash "$PT" verify stnl.json --plan-id "$(bash "$PT" id stnl.json)"

# 記録されたハッシュの末尾に改行があっても拒否すること
jq --arg h "$(jq -r '.plan.execution_bundle_sha256' plan.json)" '.plan.execution_bundle_sha256=($h + "\n")' plan.json > nlhash.json
expect_fail "recorded hash with trailing newline rejected" bash "$PT" verify nlhash.json --plan-id "$(bash "$PT" id nlhash.json)" --exec apply.sh

# 記録されたハッシュが SHA-256 の形式でなければ拒否すること
jq '.plan.execution_bundle_sha256="not-a-hash"' plan.json > badhash.json
expect_fail "malformed recorded hash rejected" bash "$PT" verify badhash.json --plan-id "$(bash "$PT" id badhash.json)" --exec apply.sh

# seal は書き込みに失敗したら非ゼロで終わり、Plan ID を表示しないこと
mkdir ro && cp plan.json ro/plan.json && chmod 500 ro
if [ "$(id -u)" -ne 0 ]; then
    if out="$(bash "$PT" seal ro/plan.json --exec apply.sh --rollback rollback.sh 2>/dev/null)"; then ng "seal succeeded in a read-only directory"
    elif printf '%s' "$out" | grep -q plan_id; then ng "seal printed plan_id after failing"
    else ok "seal fails cleanly when it cannot write"; fi
fi
chmod 700 ro

# 期限ちょうどの秒も期限切れとして拒否すること
jq --arg e "$(date -u -Is)" '.plan.expires_at=$e' plan.json > now.json
expect_fail "expiry equal to now rejected"  bash "$PT" verify now.json --plan-id "$(bash "$PT" id now.json)"

# verify は rules の形式も検査すること
jq '.plan.rules=false' plan.json > vrules.json
expect_fail "verify rejects invalid rules"  bash "$PT" verify vrules.json --plan-id "$(bash "$PT" id vrules.json)"

# seal は複数文書の入力を拒否し、ファイルを書き換えないこと
{ cat plan.json; echo '{"plan":{}}'; } > sealmulti.json
before="$(sha256sum sealmulti.json)"
expect_fail "seal rejects multiple JSON documents" bash "$PT" seal sealmulti.json --exec apply.sh --rollback rollback.sh
if [ "$before" = "$(sha256sum sealmulti.json)" ]; then ok "seal left the file unchanged"; else ng "seal modified a rejected file"; fi

# lifecycle 変更で Plan ID が変わらないこと
jq '.lifecycle.status="approved"' plan.json > ap.json
if [ "$ID" = "$(bash "$PT" id ap.json)" ]; then ok "plan-id stable across lifecycle"; else ng "plan-id changed on status transition"; fi

# rules 生成が全ルールを出すこと
N_JSON="$(jq '.plan.rules|length' plan.json)"
N_OUT="$(bash "$PT" rules plan.json | grep -c "^'ip")"
if [ "$N_JSON" = "$N_OUT" ]; then ok "rules generated ($N_OUT)"; else ng "rules mismatch json=$N_JSON out=$N_OUT"; fi

# 不正な値はシェル構文として出力されず、生成全体が失敗すること
for bad in '{"chain":"X; touch /tmp/pwn","action":"DROP"}' \
           '{"chain":"C","interface_in":"eth0$(id)","action":"DROP"}' \
           '{"chain":"C","action":"DROP; reboot"}' \
           '{"chain":"C","source":"1.2.3.4/32 -j ACCEPT","action":"DROP"}' \
           '{"chain":"C","protocol":"tcp","destination_port":"22;id","action":"DROP"}' \
           '{"chain":"C","destination_port":22,"action":"DROP"}' \
           '{"chain":"C","conntrack_states":["NEW","$(id)"],"action":"DROP"}' \
           '{"chain":"C","action":"DROP\nINVALID"}' \
           '{"chain":"C","source":"999.1.2.3/32","action":"ACCEPT"}' \
           '{"chain":"C","source":"1.2.3.4/33","action":"ACCEPT"}' \
           '{"family":"ipv6","chain":"C","source":"::::/64","action":"ACCEPT"}' \
           '{"family":"ipv6","chain":"C","source":"1:2:3:4:5:6:7:8:9","action":"ACCEPT"}' \
           '{"family":false,"chain":"C","conntrack_states":false,"action":"ACCEPT"}' \
           '{"chain":"C","interface_in":".","action":"DROP"}' \
           '{"chain":"C","interface_out":"..","action":"DROP"}' \
           '{"chain":"C","interface_in":"aaaaaaaaaaaaaaa+","action":"DROP"}' \
           '{"chain":"C","source":"192.0.2.0/08","action":"DROP"}' \
           '{"chain":"C","source":"192.0.2.0/024","action":"DROP"}' \
           '{"chain":"C","destination":"010.1.2.3","action":"DROP"}' \
           '{"chain":"C","destination":"10.01.2.3/32","action":"DROP"}' \
           '{"chain":"C","interface_out":"aaaaaaaaaaaaaaa+","action":"DROP"}' \
           '5'; do
    printf '{"plan":{"rules":[%s]}}' "$bad" > bad.json
    if out="$(bash "$PT" rules bad.json 2>/dev/null)"; then
        ng "unsafe rule accepted: $bad"
    elif [ -n "$out" ]; then
        ng "partial output on invalid rule: $bad"
    else
        ok "unsafe rule rejected: $bad"
    fi
done
# false を各フィールドで個別に拒否すること（既定値に化けない）
for f in family chain interface_in interface_out protocol source destination destination_port conntrack_states action comment; do
    printf '{"plan":{"rules":[{"chain":"C","action":"DROP","%s":false}]}}' "$f" > f.json
    if bash "$PT" rules f.json >/dev/null 2>&1; then ng "false accepted for $f"; else ok "false rejected for $f"; fi
done

# 同じ文書の中で「正しいルール → 不正なルール」の順でも、非ゼロ終了かつ何も出力しないこと
printf '{"plan":{"rules":[{"chain":"C","action":"ACCEPT"},{"chain":"C","action":"BOGUS"},{"chain":"C","action":"DROP"}]}}' > mixed.json
if out="$(bash "$PT" rules mixed.json 2>/dev/null)"; then ng "mixed valid/invalid rules accepted"
elif [ -n "$out" ]; then ng "partial output for mixed valid/invalid rules"
else ok "mixed valid/invalid rules rejected with no output"; fi

# インターフェース名の長さ: 15文字・14文字＋"+"・eth+ は受理
for ifn in aaaaaaaaaaaaaaa aaaaaaaaaaaaaa+ eth+; do
    printf '{"plan":{"rules":[{"chain":"C","interface_in":"%s","action":"DROP"}]}}' "$ifn" > ifn.json
    if bash "$PT" rules ifn.json >/dev/null 2>&1; then ok "interface accepted: $ifn"; else ng "interface rejected: $ifn"; fi
    jq --arg i "$ifn" '.plan.preserve_cidrs_v4=[]|.plan.preserve_cidrs_v6=[]|.plan.preserve_interfaces=[$i]' plan.json > ifk.json
    expect_pass "preserved interface accepted: $ifn" bash "$PT" verify ifk.json --plan-id "$(bash "$PT" id ifk.json)"
done

# 先頭ゼロの IPv4 を含む規則が混ざっていれば、出力ゼロで失敗すること
printf '{"plan":{"rules":[{"chain":"C","source":"203.0.113.10/32","action":"ACCEPT"},{"chain":"C","source":"192.0.2.0/024","action":"DROP"}]}}' > lz.json
if out="$(bash "$PT" rules lz.json 2>/dev/null)"; then ng "leading-zero rule accepted in mixed list"
elif [ -n "$out" ]; then ng "partial output with leading-zero rule"
else ok "leading-zero rule rejected with no output"; fi
# 0 そのもの（0.0.0.0/0）と通常の値は受理
printf '{"plan":{"rules":[{"chain":"C","source":"10.0.0.0/8","destination":"0.0.0.0/0","action":"DROP"}]}}' > zero.json
if bash "$PT" rules zero.json >/dev/null 2>&1; then ok "plain zero accepted"; else ng "plain zero rejected"; fi

# 知らない項目・向きの矛盾は拒否すること
for bad in '{"chain":"INPUT","protocol":"tcp","destination_ports":[22],"action":"ACCEPT"}' \
           '{"chain":"INPUT","table":"nat","action":"ACCEPT"}' \
           '{"chain":"INPUT","interface_out":"eth0","action":"DROP"}' \
           '{"chain":"OUTPUT","interface_in":"eth0","action":"DROP"}' \
           '{"chain":"IR_IN","hook":"INPUT","interface_out":"eth0","action":"DROP"}' \
           '{"chain":"IR_OUT","hook":"OUTPUT","interface_in":"eth0","action":"DROP"}' \
           '{"chain":"INPUT","hook":"OUTPUT","action":"DROP"}' \
           '{"chain":"C","hook":"PREROUTING","action":"DROP"}' \
           '{"chain":"C","hook":false,"action":"DROP"}'; do
    printf '{"plan":{"rules":[{"chain":"C","action":"ACCEPT"},%s]}}' "$bad" > uk.json
    if out="$(bash "$PT" rules uk.json 2>/dev/null)"; then ng "accepted: $bad"
    elif [ -n "$out" ]; then ng "partial output: $bad"
    else ok "rejected with no output: $bad"; fi
done
# 正しい組み合わせは受理
printf '{"plan":{"rules":[{"chain":"FORWARD","interface_in":"eth0","interface_out":"eth1","action":"DROP"},{"chain":"IR_IN","hook":"INPUT","interface_in":"lo","action":"RETURN"}]}}' > dir.json
if [ "$(bash "$PT" rules dir.json | grep -c "^'ip")" = "2" ]; then ok "consistent chain/interface accepted"; else ng "consistent chain/interface rejected"; fi

# ポートは整数の十進表記で出力すること（22.0 → 22、1e3 → 1000）
printf '{"plan":{"rules":[{"chain":"C","protocol":"tcp","destination_port":22.0,"action":"ACCEPT"},{"chain":"C","protocol":"tcp","destination_port":1e3,"action":"ACCEPT"}]}}' > port.json
if [ "$(bash "$PT" rules port.json | grep -o "'--dport' '[^']*'" | tr '\n' ' ')" = "'--dport' '22' '--dport' '1000' " ]; then ok "ports normalized to integers"; else ng "ports not normalized: $(bash "$PT" rules port.json | grep -o "'--dport' '[^']*'")"; fi

# rules が配列でなければ拒否すること
printf '{"plan":{"rules":false}}' > rf.json
if bash "$PT" rules rf.json >/dev/null 2>&1; then ng "non-array rules accepted"; else ok "non-array rules rejected"; fi
# JSON 文書が複数あれば、どのコマンドも拒否すること（部分出力・空ハッシュを返さない）
{ cat plan.json; echo '{"plan":{"rules":[]}}'; } > multi.json
for sub in id rules; do
    if out="$(bash "$PT" "$sub" multi.json 2>/dev/null)"; then ng "$sub accepted multiple JSON documents"
    elif [ -n "$out" ]; then ng "$sub printed output for multiple JSON documents"
    else ok "$sub rejects multiple JSON documents"; fi
done
if bash "$PT" verify multi.json --plan-id "$ID" >/dev/null 2>&1; then ng "verify accepted multiple JSON documents"; else ok "verify rejects multiple JSON documents"; fi
# 正しい IPv6 / IPv4 は通ること
printf '{"plan":{"rules":[{"family":"ipv6","chain":"C","source":"2001:db8::1/128","action":"DROP"},{"chain":"C","protocol":"tcp","source":"203.0.113.10","destination_port":22,"action":"ACCEPT"}]}}' > good.json
if [ "$(bash "$PT" rules good.json | grep -c "^'ip")" = "2" ]; then ok "valid IPv4/IPv6 rules accepted"; else ng "valid rules rejected"; fi

# コメント中の改行は # 行の中に収まること
printf '{"plan":{"rules":[{"chain":"C","action":"DROP","comment":"ok\\nreboot"}]}}' > cm.json
if [ "$(bash "$PT" rules cm.json | grep -vc '^#\|^'"'"'ip')" = "0" ]; then ok "comment newline neutralized"; else ng "comment newline escaped the comment line"; fi

# source_port: 整数・tcp/udp 必須・--sport を生成
jq '.plan.rules = [{"family":"ipv4","hook":"OUTPUT","chain":"IR_CONTAINMENT_OUT","protocol":"udp","source_port":41641,"action":"RETURN"}]' plan.json > sp.json
if bash "$PT" rules sp.json 2>/dev/null | grep -q "'--sport' '41641'"; then ok "source_port generates --sport"; else ng "source_port generates --sport"; fi
jq '.plan.rules = [{"family":"ipv4","hook":"OUTPUT","chain":"IR_CONTAINMENT_OUT","source_port":41641,"action":"RETURN"}]' plan.json > sp2.json
expect_fail "source_port needs tcp/udp"   bash "$PT" rules sp2.json
jq '.plan.rules = [{"family":"ipv4","hook":"OUTPUT","chain":"IR_CONTAINMENT_OUT","protocol":"udp","source_port":"41641","action":"RETURN"}]' plan.json > sp3.json
expect_fail "source_port must be integer" bash "$PT" rules sp3.json
jq '.plan.rules = [{"family":"ipv4","hook":"OUTPUT","chain":"IR_CONTAINMENT_OUT","protocol":"udp","source_port":70000,"action":"RETURN"}]' plan.json > sp4.json
expect_fail "source_port range"           bash "$PT" rules sp4.json
expect_pass "example plan rules generate" bash "$PT" rules plan.json

echo "  --- plan_tool: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
