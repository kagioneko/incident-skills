#!/usr/bin/env bash
# verify_delete_confirm.sh の自己テスト
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
V="$PWD/plugins/incident-skills/skills/incident-cleanup/scripts/verify_delete_confirm.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
W="$TMP/evidence/working-copy"
mkdir -p "$TMP/evidence/original" "$W/proj/subdir" "$W/ai_sessions"
echo secret > "$W/proj/.env"
echo hist   > "$W/proj/.bash_history"
echo x      > "$W/proj/normal.txt"
echo orig   > "$TMP/evidence/original/auth.log"
echo sess   > "$W/ai_sessions/claude.jsonl"
ln -s ../../original/auth.log "$W/proj/link"
echo sp     > "$W/proj/space.txt "
echo nsp    > "$W/proj/space.txt"
P="$TMP/proposed.txt"
printf '%s\n' "$W/proj/.env" "$W/proj/normal.txt" "$W/proj/subdir" "$W/proj/link" \
    "$TMP/evidence/original/auth.log" "$W/proj/.bash_history" "$W/ai_sessions/claude.jsonl" \
    "$W/proj/nope" "$W/proj/space.txt " > "$P"

PASS=0; FAIL=0
ok(){ echo "  ok   $1"; PASS=$((PASS+1)); }
ng(){ echo "  FAIL $1"; FAIL=$((FAIL+1)); }
run(){ printf '%s\n' "$@" | bash "$V" --working-copy "$W" --proposed "$P" >/dev/null 2>&1; }
allow(){ local l="$1"; shift; if run "$@"; then ok "$l"; else ng "$l (should allow)"; fi; }
deny(){  local l="$1"; shift; if run "$@"; then ng "$l (should deny)"; else ok "$l"; fi; }

allow "normal file"          "DELETE-CONFIRM" "$W/proj/.env"
allow "multiple files"       "DELETE-CONFIRM" "$W/proj/.env" "$W/proj/normal.txt"
deny  "no header"            "$W/proj/.env"
deny  "bad header"           "DELETE CONFIRM" "$W/proj/.env"
deny  "relative path"        "DELETE-CONFIRM" "proj/.env"
deny  "glob"                 "DELETE-CONFIRM" "$W/proj/*"
deny  "tilde"                "DELETE-CONFIRM" "$(printf '~')/proj/.env"
deny  "directory"            "DELETE-CONFIRM" "$W/proj/subdir"
deny  "symlink"              "DELETE-CONFIRM" "$W/proj/link"
deny  "outside working-copy" "DELETE-CONFIRM" "$TMP/evidence/original/auth.log"
deny  "protected history"    "DELETE-CONFIRM" "$W/proj/.bash_history"
deny  "protected ai session" "DELETE-CONFIRM" "$W/ai_sessions/claude.jsonl"
deny  "nonexistent"          "DELETE-CONFIRM" "$W/proj/nope"
deny  "one bad aborts batch" "DELETE-CONFIRM" "$W/proj/.env" "$W/proj/.bash_history"

# 空白・CR を削って別のファイルに読み替えない
# 末尾空白のファイル名は正規化せず拒否する（空白なしの別ファイルを消さない）
deny  "trailing-space name rejected, not trimmed" "DELETE-CONFIRM" "$W/proj/space.txt "
if [ -f "$W/proj/space.txt" ] && [ -f "$W/proj/space.txt " ]; then ok "both files untouched"; else ng "both files untouched"; fi
deny  "not proposed (trimmed name)" "DELETE-CONFIRM" "$W/proj/space.txt"
deny  "leading space"        "DELETE-CONFIRM" " $W/proj/.env"
deny  "trailing space on proposed path" "DELETE-CONFIRM" "$W/proj/.env "
deny  "CRLF path"            "DELETE-CONFIRM" "$W/proj/.env"$'\r'
deny  "CRLF header"          "DELETE-CONFIRM"$'\r' "$W/proj/.env"
deny  "header with trailing space" "DELETE-CONFIRM " "$W/proj/.env"

# --proposed は必須
if printf '%s\n' "DELETE-CONFIRM" "$W/proj/.env" | bash "$V" --working-copy "$W" >/dev/null 2>&1; then
    ng "missing --proposed (should deny)"; else ok "missing --proposed"; fi
if printf '%s\n' "DELETE-CONFIRM" "$W/proj/.env" | bash "$V" --working-copy "$W" --proposed "$TMP/none" >/dev/null 2>&1; then
    ng "unreadable --proposed (should deny)"; else ok "unreadable --proposed"; fi

# マウント境界: working-copy 自身がマウントポイントなら拒否
MP=""
for c in /dev/shm /run/lock /tmp; do
    if [ -d "$c" ] && mountpoint -q "$c" 2>/dev/null; then MP="$c"; break; fi
done
if [ -n "$MP" ]; then
    printf '%s\n' "DELETE-CONFIRM" "$MP/nonexistent-ir-test" | bash "$V" --working-copy "$MP" --proposed "$P" >/dev/null 2>&1
    rc=$?
    if [ "$rc" -eq 2 ]; then ok "working-copy is a mountpoint ($MP)"; else ng "working-copy is a mountpoint ($MP) rc=$rc (want 2)"; fi
else
    echo "  skip working-copy-is-mountpoint (no candidate mountpoint)"
fi

# マウント境界: 同じファイルシステム内の bind mount（root 権限がある CI でだけ実行）
if [ "$(id -u)" -eq 0 ] || sudo -n true 2>/dev/null; then
    SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo -n"
    mkdir -p "$W/bound"
    if $SUDO mount --bind "$TMP/evidence/original" "$W/bound" 2>/dev/null; then
        printf '%s\n' "$W/bound/auth.log" >> "$P"
        deny "same-fs bind mount under working-copy" "DELETE-CONFIRM" "$W/bound/auth.log"
        deny "any target while a mount exists under working-copy" "DELETE-CONFIRM" "$W/proj/.env"
        $SUDO umount "$W/bound"
        if [ -f "$TMP/evidence/original/auth.log" ]; then ok "original survived"; else ng "original survived"; fi
    else
        echo "  skip same-fs bind mount (mount --bind failed)"
    fi
else
    echo "  skip same-fs bind mount (needs root)"
fi

echo "  --- delete-confirm: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
