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

# 完全な YAML パーサーは使えない前提なので、曖昧なものは合格にしない方針で検査する。
#   - キー名は、引用されていても・フロー形式の中でも・どこに書かれていても数える
#   - 数がちょうど1で、その1行が期待どおりの素の形のときだけ合格
#   - アンカー・エイリアス・マージキー・タグ（& * << !!）があれば不合格
# Claude Code: 1行目の "---" から閉じの "---" までの frontmatter に
#   disable-model-invocation: true がちょうど1行
claude_frontmatter_ok() {
  awk 'NR == 1 { if ($0 !~ /^---[[:space:]]*$/) exit 1; next }
    /^---[[:space:]]*$/ { closed = 1; exit }
    /(^|[[:space:]{,])[&*!]|<</ { bad = 1 }
    /disable-model-invocation/ {
      n++
      if ($0 ~ /^disable-model-invocation:[[:space:]]*true[[:space:]]*$/) t++
    }
    END { if (!closed || bad || n != 1 || t != 1) exit 1 }' "$1"
}

# Codex: 最上位の素の "policy:" がちょうど1行、その直下（2文字インデント）に
#   allow_implicit_invocation: false がちょうど1行。ファイル中の同名の記述は他に無いこと
codex_policy_ok() {
  awk '/(^|[[:space:]{,])[&*!]|<</ { bad = 1 }
    /policy/ && /^[^[:space:]#]/ && $0 !~ /^(interface|[A-Za-z_]+_policy):/ {
      if ($0 ~ /^["\047]?policy["\047]?[[:space:]]*:/) npol++
    }
    /^[^[:space:]#][^:]*:/ { inpol = ($0 ~ /^policy:[[:space:]]*$/); next }
    /allow_implicit_invocation/ {
      n++
      if (inpol && $0 ~ /^  allow_implicit_invocation:[[:space:]]*false[[:space:]]*$/) f++
    }
    END { if (bad || npol != 1 || n != 1 || f != 1) exit 1 }' "$1"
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
