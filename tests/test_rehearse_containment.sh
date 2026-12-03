#!/usr/bin/env bash
# rehearse_containment.sh の自己テスト
#   iptables / ip6tables / ip / ss / lsmod は偽物（スタブ）に差し替える。
#   本物のファイアウォールには触れない。各実行は timeout で時間を区切る。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
R="$PWD/plugins/incident-skills/skills/incident-response/scripts/rehearse_containment.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
STUB="$TMP/bin"; mkdir -p "$STUB"
export STUB_STATE="$TMP/state"

cat > "$STUB/iptables" <<'EOF'
#!/usr/bin/env bash
d="$STUB_STATE/$(basename "$0")"; mkdir -p "$d"
if [ "$*" = "-m conntrack --help" ]; then echo "  --ctstate"; exit 0; fi
if [ "${1:-}" = "-w" ]; then shift 2; fi
case "${1:-}" in
    -S) [ -n "${STUB_LIST_FAIL:-}" ] && exit 4
        echo "-P INPUT ACCEPT"; for f in "$d"/*; do [ -e "$f" ] && echo "-N $(basename "$f")"; done; exit 0 ;;
    -N) [ -e "$d/$2" ] && exit 1; : > "$d/$2" ;;
    -X) rm -f "$d/$2" ;;
    -nL) [ -e "$d/$2" ] ;;
    -A|-F|-I) exit 0 ;;
    -C|-D) exit 1 ;;
    *) exit 0 ;;
esac
EOF
cp "$STUB/iptables" "$STUB/ip6tables"
printf '#!/usr/bin/env bash\ncase "$*" in "link show lo") exit 0;; *) exit 1;; esac\n' > "$STUB/ip"
printf '#!/usr/bin/env bash\necho header\n' > "$STUB/ss"
printf '#!/usr/bin/env bash\necho "nf_conntrack 1 0"\n' > "$STUB/lsmod"
printf '#!/usr/bin/env bash\nexit 1\n' > "$STUB/sshd"
REAL_PGREP="$(command -v pgrep)"
printf '#!/usr/bin/env bash\n[ -n "${STUB_PGREP_FAIL:-}" ] && exit 3\nexec %q "$@"\n' "$REAL_PGREP" > "$STUB/pgrep"
chmod +x "$STUB"/*
export PATH="$STUB:$PATH"
export TMPDIR="$TMP"
unset SSH_CONNECTION

PASS=0; FAIL=0
ok(){ echo "  ok   $1"; PASS=$((PASS+1)); }
ng(){ echo "  FAIL $1"; FAIL=$((FAIL+1)); }
reset_state(){ rm -rf "$STUB_STATE"; mkdir -p "$STUB_STATE/iptables" "$STUB_STATE/ip6tables"; }
run(){ timeout 60 bash "$R" "$@"; }
expect_rc(){ local l="$1" want="$2" got="$3"; if [ "$got" -eq "$want" ]; then ok "$l"; else ng "$l (rc=$got, want $want)"; fi; }
deadman_pid(){ sed -n 's/^  PID \([0-9]*\) で待機中.*/\1/p' "$1" | head -1; }
gone(){ local pid="$1"; [ -n "$pid" ] || return 1; for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.2; done; return 1; }

echo 'iptables -N IR_CONTAINMENT_IN' > "$TMP/apply.sh"
echo 'exit 3' > "$TMP/apply_fail.sh"
printf 'sleep 30\niptables -N IR_CONTAINMENT_IN\n' > "$TMP/apply_slow.sh"
printf '(sleep 15; iptables -N IR_CONTAINMENT_IN) &\nexit 3\n' > "$TMP/apply_bgfail.sh"
printf '(trap "" TERM; sleep 15; iptables -N IR_CONTAINMENT_IN) &\nexit 0\n' > "$TMP/apply_bgok.sh"

# --- 引数 ---
reset_state
run --execute </dev/null >/dev/null 2>&1;                   expect_rc "--execute needs --apply" 2 $?
run --execute --apply "$TMP/apply.sh" --timeout 10 </dev/null >/dev/null 2>&1; expect_rc "timeout lower bound" 2 $?
run --execute --apply "$TMP/apply.sh" --timeout 1x </dev/null >/dev/null 2>&1; expect_rc "timeout must be integer" 2 $?
run --apply "$TMP/apply.sh" </dev/null >/dev/null 2>&1;     expect_rc "--apply without --execute" 2 $?
run --bogus </dev/null >/dev/null 2>&1;                     expect_rc "unknown option" 2 $?

# --- チェックモードの終了コード ---
reset_state
run </dev/null >/dev/null 2>&1;                             expect_rc "check passes on clean host" 0 $?
: > "$STUB_STATE/iptables/IR_CONTAINMENT_IN"
run </dev/null >/dev/null 2>&1;                             expect_rc "check fails on leftover chain" 1 $?

# --- 既存の隔離チェーンがあれば実適用へ進まず、そのチェーンを消さない ---
printf 'REHEARSE-EXECUTE\nOK\n' | run --execute --apply "$TMP/apply.sh" --timeout 60 >"$TMP/o1" 2>&1
expect_rc "execute refuses with existing chain" 1 $?
if [ -e "$STUB_STATE/iptables/IR_CONTAINMENT_IN" ]; then ok "existing chain left intact"; else ng "existing chain left intact"; fi
if grep -q 'デッドマンスイッチを設置' "$TMP/o1"; then ng "no deadman when refusing"; else ok "no deadman when refusing"; fi

# --- 正常系: 適用 → OK → ロールバック → チェーン消滅 → タイマー解除 ---
reset_state
printf 'REHEARSE-EXECUTE\nOK\n' | run --execute --apply "$TMP/apply.sh" --timeout 60 >"$TMP/o2" 2>&1
expect_rc "execute OK path" 0 $?
if [ ! -e "$STUB_STATE/iptables/IR_CONTAINMENT_IN" ]; then ok "chain removed by rollback"; else ng "chain removed by rollback"; fi
pid="$(deadman_pid "$TMP/o2")"
if gone "$pid"; then ok "deadman cancelled after rollback"; else ng "deadman cancelled after rollback (pid=$pid)"; kill -- "-$pid" 2>/dev/null; fi
if awk '/適用開始/{a=NR} /デッドマン設置/{d=NR} END{exit !(d && a && d<a)}' "$TMP"/ir_rehearsal.*/rehearsal.log 2>/dev/null; then
    ok "deadman armed before apply"; else ng "deadman armed before apply"; fi

# --- 接続確認が OK でなければ、戻したうえで失敗扱い ---
reset_state
printf 'REHEARSE-EXECUTE\nNG\n' | run --execute --apply "$TMP/apply.sh" --timeout 60 >"$TMP/o3" 2>&1
expect_rc "execute NG answer exits 1" 1 $?
if [ ! -e "$STUB_STATE/iptables/IR_CONTAINMENT_IN" ]; then ok "rolled back after NG"; else ng "rolled back after NG"; fi
pid="$(deadman_pid "$TMP/o3")"; gone "$pid" && ok "deadman cancelled after NG rollback" || { ng "deadman cancelled after NG rollback"; kill -- "-$pid" 2>/dev/null; }

# --- 適用が失敗したら、すぐ戻して失敗扱い ---
reset_state
printf 'REHEARSE-EXECUTE\n' | run --execute --apply "$TMP/apply_fail.sh" --timeout 60 >"$TMP/o4" 2>&1
expect_rc "apply failure exits 1" 1 $?
pid="$(deadman_pid "$TMP/o4")"; gone "$pid" && ok "deadman cancelled after apply failure" || { ng "deadman cancelled after apply failure"; kill -- "-$pid" 2>/dev/null; }

# --- 確認文字列が違えば何もしない ---
reset_state
printf 'yes\n' | run --execute --apply "$TMP/apply.sh" --timeout 60 >"$TMP/o5" 2>&1
expect_rc "wrong confirmation aborts" 1 $?
if [ ! -e "$STUB_STATE/iptables/IR_CONTAINMENT_IN" ]; then ok "nothing applied without confirmation"; else ng "nothing applied without confirmation"; fi

# --- 適用が時間制限（timeout/3）を超えたら、止めてから戻す（期限後にルールが入らない）---
reset_state
printf 'REHEARSE-EXECUTE\n' | run --execute --apply "$TMP/apply_slow.sh" --timeout 60 >"$TMP/o6" 2>&1
expect_rc "slow apply is stopped" 1 $?
sleep 12
if [ ! -e "$STUB_STATE/iptables/IR_CONTAINMENT_IN" ]; then ok "no chain added after apply limit"; else ng "no chain added after apply limit"; fi
pid="$(deadman_pid "$TMP/o6")"; gone "$pid" && ok "deadman cancelled after slow-apply rollback" || { ng "deadman cancelled after slow-apply rollback"; kill -- "-$pid" 2>/dev/null; }

# --- 適用スクリプトが残したバックグラウンド処理も止める（失敗で即終了・TERM を無視する子）---
for v in bgfail bgok; do
    reset_state
    printf 'REHEARSE-EXECUTE\nOK\n' | run --execute --apply "$TMP/apply_$v.sh" --timeout 60 >"$TMP/o_$v" 2>&1
    rc=$?
    sleep 18
    if [ ! -e "$STUB_STATE/iptables/IR_CONTAINMENT_IN" ]; then ok "leftover child of apply ($v) cannot add chain later"; else ng "leftover child of apply ($v) cannot add chain later"; fi
    pid="$(deadman_pid "$TMP/o_$v")"; [ -n "$pid" ] && kill -- "-$pid" 2>/dev/null
    [ "$v" = bgfail ] && expect_rc "apply failure with background child exits 1" 1 "$rc"
done

# --- pgrep が失敗したら「空」とみなさず、タイマーを残して失敗 ---
reset_state
printf 'REHEARSE-EXECUTE\nOK\n' | STUB_PGREP_FAIL=1 run --execute --apply "$TMP/apply.sh" --timeout 60 >"$TMP/o8" 2>&1
expect_rc "pgrep failure is not 'group empty'" 1 $?
pid="$(deadman_pid "$TMP/o8")"
if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then ok "deadman kept when pgrep fails"; else ng "deadman kept when pgrep fails"; fi
[ -n "$pid" ] && kill -- "-$pid" 2>/dev/null

# --- 照会できなければ「消えた」と判定せず、タイマーを残す ---
reset_state
printf 'REHEARSE-EXECUTE\nOK\n' | STUB_LIST_FAIL=1 run --execute --apply "$TMP/apply.sh" --timeout 60 >"$TMP/o7" 2>&1
expect_rc "list failure is not success" 1 $?
pid="$(deadman_pid "$TMP/o7")"
if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then ok "deadman kept when listing fails"; else ng "deadman kept when listing fails"; fi
[ -n "$pid" ] && kill -- "-$pid" 2>/dev/null

echo "  --- rehearse: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
