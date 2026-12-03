#!/usr/bin/env bash
set -uo pipefail
ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
RUNTIME=auto; TARGET=""; FAIL=0; WARN=0
ok() { printf 'OK      %s\n' "$*"; }
warn() { printf 'WARNING %s\n' "$*"; WARN=$((WARN + 1)); }
fail() { printf 'FAIL    %s\n' "$*"; FAIL=$((FAIL + 1)); }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    --runtime) [ "$#" -ge 2 ] || die '--runtime requires a value'; RUNTIME=$2; shift 2 ;;
    --target) [ "$#" -ge 2 ] || die '--target requires a value'; TARGET=$2; shift 2 ;;
    -h|--help) echo 'Usage: ./doctor.sh [--runtime auto|claude-code|codex|antigravity] [--target DIR]'; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done
detect_runtime() {
  found=""
  if [ -n "${CODEX_HOME:-}" ] || [ -d "${HOME}/.codex" ] || command -v codex >/dev/null 2>&1; then found="${found} codex"; fi
  if [ -d "${HOME}/.claude" ] || command -v claude >/dev/null 2>&1; then found="${found} claude-code"; fi
  if [ -d "${HOME}/.antigravity" ] || command -v antigravity >/dev/null 2>&1; then found="${found} antigravity"; fi
  set -- $found; [ "$#" -eq 1 ] || return 1; printf '%s\n' "$1"
}
[ "$RUNTIME" = auto ] && { RUNTIME="$(detect_runtime)" || die 'runtime detection ambiguous; pass --runtime'; }
ADAPTER="$ROOT/adapters/$RUNTIME/adapter.conf"; [ -f "$ADAPTER" ] || die "adapter missing: $ADAPTER"
# shellcheck disable=SC1090
. "$ADAPTER"
[ -n "$TARGET" ] || TARGET=$DEFAULT_SKILLS_DIR
[ -n "$TARGET" ] || die 'no verified default directory; pass --target'
printf 'Runtime: %s (%s)\nTarget:  %s\n\n' "$DISPLAY_NAME" "$RUNTIME" "$TARGET"
for c in bash realpath sha256sum; do command -v "$c" >/dev/null 2>&1 && ok "$c available" || fail "$c missing"; done
command -v jq >/dev/null 2>&1 && ok 'jq available' || warn 'jq missing; plan_tool.sh cannot run'
for skill in incident-response incident-containment incident-cleanup; do
  if [ -f "$TARGET/$skill/SKILL.md" ]; then
    ok "$skill installed"
    [ -f "$TARGET/$skill/.incident-skills-managed" ] && ok "$skill installer-managed" || warn "$skill not installer-managed"
  elif [ "$skill" = incident-response ]; then fail 'incident-response missing'
  else warn "$skill not installed (safe default on unverified runtimes)"; fi
done
# 表示を3段階に分ける:
#   (1) 仕様: ランタイムの公式仕様に自動起動を止める設定がある（adapter の値）
#   (2) 設定構造: この target のファイルで、その設定が正しい位置・値で入っている（下で検査）
#   (3) 実環境での動作: モデルセッションで実際に止まることの確認。doctor では検査できない
[ "$AUTO_INVOCATION_CONTROL" = verified ] && ok 'automatic-invocation control exists in runtime spec (adapter); real-session behaviour is NOT tested here, see RUNTIME_SUPPORT.md' || warn 'automatic-invocation control UNKNOWN; privileged skills must remain opt-in'

# 完全な YAML パーサーは使えない前提なので、このリポジトリが生成する「限定された書式」だけを
# 合格にする。解釈できない構文（明示キー "? "、引用・エスケープされたキー、フロー形式 {…} […]、
# アンカー・エイリアス・タグ、重複キー）は、安全な設定に見えても不合格にする。
#
# Claude Code: 1行目 "---" から閉じ "---" までの frontmatter。
#   最上位の行は「小文字・数字・ハイフンのキー: 値」か、インデントされた継続行だけ。
#   最上位キーの重複は不可。disable-model-invocation: true がちょうど1行。
#   値は「同じ行で終わる」形だけ: 素の値（引用符・記号で始まらない）、同じ行で閉じる引用、
#   またはブロックスカラー（> や |）。インデントされた継続行は、ブロックスカラーの直後だけ許す。
claude_frontmatter_ok() {
  awk 'NR == 1 { if ($0 !~ /^---[[:space:]]*$/) exit 1; next }
    /^---[[:space:]]*$/ { closed = 1; exit }
    /^[[:space:]]*$/ { next }
    /^[[:space:]]/ { if (!inblock) bad = 1; next }
    { inblock = 0 }
    $0 !~ /^[a-z0-9][a-z0-9-]*:([[:space:]]|$)/ { bad = 1; next }
    {
      key = $0; sub(/:.*/, "", key)
      if (seen[key]++) bad = 1
      val = $0; sub(/^[^:]*:[[:space:]]*/, "", val); sub(/[[:space:]]+$/, "", val)
      if (val ~ /^[>|]([1-9][-+]?|[-+][1-9]?)?$/) inblock = 1
      else if (val ~ /^"[^"\\]*"$/ || val ~ /^\047[^\047]*\047$/) ;
      else if (val ~ /^[A-Za-z0-9_.\/][^#]*$/ && val !~ /[:]( |$)/) ;
      else if (val != "") bad = 1
      if (key == "disable-model-invocation") { n++; if (val == "true") t++ }
    }
    END { if (!closed || bad || n != 1 || t != 1) exit 1 }' "$1"
}

# Codex: agents/openai.yaml。許すのは次の行だけ:
#   空行・コメント / 最上位 "key:"（値なし）/ 2文字インデントの "key: 値"
#   値はプレーンな英数字等か、バックスラッシュを含まない二重引用符の文字列。
#   キーの重複は（最上位・同じ親の下とも）不可。
#   policy: の下に allow_implicit_invocation: false がちょうど1行。
codex_policy_ok() {
  awk '/^[[:space:]]*(#.*)?$/ { next }
    /^[a-z_]+:[[:space:]]*$/ {
      top = $0; sub(/:.*/, "", top)
      if (seen[top]++) bad = 1
      next
    }
    /^  [a-z_]+:[[:space:]]+("[^"\\]*"|[A-Za-z0-9_.\/$-][A-Za-z0-9_.\/$ -]*)[[:space:]]*$/ {
      if (top == "") { bad = 1; next }
      key = $0; sub(/^  /, "", key); sub(/:.*/, "", key)
      if (seen[top SUBSEP key]++) bad = 1
      if (key == "allow_implicit_invocation") {
        n++
        if (top == "policy" && $0 ~ /^  allow_implicit_invocation:[[:space:]]*false[[:space:]]*$/) f++
      }
      next
    }
    { bad = 1 }
    END { if (bad || n != 1 || f != 1) exit 1 }' "$1"
}
if [ "$RUNTIME" = codex ]; then
  for skill in incident-containment incident-cleanup; do
    policy="$TARGET/$skill/agents/openai.yaml"
    if [ -f "$policy" ] && codex_policy_ok "$policy"; then
      ok "$skill Codex policy.allow_implicit_invocation=false (structure checked)"
    elif [ -f "$TARGET/$skill/SKILL.md" ]; then
      fail "$skill Codex implicit-invocation policy missing"
    fi
  done
elif [ "$RUNTIME" = claude-code ]; then
  for skill in incident-containment incident-cleanup; do
    if [ -f "$TARGET/$skill/SKILL.md" ] && claude_frontmatter_ok "$TARGET/$skill/SKILL.md"; then
      ok "$skill Claude frontmatter disable-model-invocation=true (structure checked)"
    elif [ -f "$TARGET/$skill/SKILL.md" ]; then
      fail "$skill Claude automatic-invocation frontmatter missing"
    fi
  done
fi
warn 'OS read-only/ACL protection is not proven here; verify evidence/original separately'
for tool in incident-containment/scripts/plan_tool.sh incident-cleanup/scripts/verify_delete_confirm.sh; do
  [ ! -f "$TARGET/$tool" ] || { [ -x "$TARGET/$tool" ] && ok "$tool executable" || fail "$tool not executable"; }
done
printf '\nSummary: %d failure(s), %d warning(s)\n' "$FAIL" "$WARN"
[ "$FAIL" -eq 0 ]
