#!/usr/bin/env bash
set -uo pipefail
ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
export HOME="$TMP/home"; mkdir -p "$HOME/.codex"
pass=0; fail=0
check() { if "$@"; then pass=$((pass+1)); else echo "FAIL: $*"; fail=$((fail+1)); fi; }

CODEX_TARGET="$TMP/codex-skills"
"$ROOT/install.sh" --runtime codex --target "$CODEX_TARGET" > "$TMP/codex-dry.txt"
check test ! -e "$CODEX_TARGET"
"$ROOT/install.sh" --runtime codex --target "$CODEX_TARGET" --apply > "$TMP/codex-apply.txt"
check test -f "$CODEX_TARGET/incident-response/SKILL.md"
check test -f "$CODEX_TARGET/incident-containment/SKILL.md"
check test -f "$CODEX_TARGET/incident-cleanup/SKILL.md"
check grep -q '^  allow_implicit_invocation: false$' "$CODEX_TARGET/incident-containment/agents/openai.yaml"
check grep -q '^  allow_implicit_invocation: false$' "$CODEX_TARGET/incident-cleanup/agents/openai.yaml"
"$ROOT/doctor.sh" --runtime codex --target "$CODEX_TARGET" > "$TMP/codex-doctor.txt"
check grep -q 'Summary: 0 failure' "$TMP/codex-doctor.txt"
if "$ROOT/install.sh" --runtime codex --target "$CODEX_TARGET" --apply > /dev/null 2>&1; then check false; else check true; fi
"$ROOT/uninstall.sh" --target "$CODEX_TARGET" > "$TMP/codex-uninstall-dry.txt"
check test -f "$CODEX_TARGET/incident-response/SKILL.md"
"$ROOT/uninstall.sh" --target "$CODEX_TARGET" --apply > /dev/null
check test ! -e "$CODEX_TARGET/incident-response"

CLAUDE_TARGET="$TMP/claude-skills"
"$ROOT/install.sh" --runtime claude-code --target "$CLAUDE_TARGET" --apply > /dev/null
check grep -q '^disable-model-invocation: true$' "$CLAUDE_TARGET/incident-containment/SKILL.md"
check grep -q '^disable-model-invocation: true$' "$CLAUDE_TARGET/incident-cleanup/SKILL.md"
if grep -q '^disable-model-invocation: true$' "$CLAUDE_TARGET/incident-response/SKILL.md"; then check false; else check true; fi
"$ROOT/doctor.sh" --runtime claude-code --target "$CLAUDE_TARGET" > "$TMP/claude-doctor.txt"
check grep -q 'Summary: 0 failure' "$TMP/claude-doctor.txt"

ANTIGRAVITY_TARGET="$TMP/antigravity-skills"
"$ROOT/install.sh" --runtime antigravity --target "$ANTIGRAVITY_TARGET" --apply > /dev/null
check test -f "$ANTIGRAVITY_TARGET/incident-response/SKILL.md"
check test ! -e "$ANTIGRAVITY_TARGET/incident-cleanup"

# --- doctor: 文字列があるだけでは合格にしない（frontmatter 外・policy 外・重複・矛盾）---
doctor_fails() { if "$ROOT/doctor.sh" --runtime "$1" --target "$2" > "$TMP/doc.txt" 2>&1; then return 1; fi; grep -q '^FAIL' "$TMP/doc.txt"; }
D1="$TMP/doc-claude"; cp -R "$CLAUDE_TARGET" "$D1"
f="$D1/incident-cleanup/SKILL.md"
grep -v '^disable-model-invocation: true$' "$f" > "$f.t" && printf '\ndisable-model-invocation: true\n' >> "$f.t" && mv "$f.t" "$f"
check doctor_fails claude-code "$D1"
D2="$TMP/doc-claude2"; cp -R "$CLAUDE_TARGET" "$D2"
f="$D2/incident-cleanup/SKILL.md"
awk 'NR==2{print "disable-model-invocation: false"} {print}' "$f" > "$f.t" && mv "$f.t" "$f"
check doctor_fails claude-code "$D2"
"$ROOT/install.sh" --runtime codex --target "$TMP/doc-codex-base" --apply > /dev/null
D3="$TMP/doc-codex"; cp -R "$TMP/doc-codex-base" "$D3"
f="$D3/incident-cleanup/agents/openai.yaml"
printf 'interface:\n  display_name: "x"\n  note: |\n  allow_implicit_invocation: false\npolicy:\n  other: 1\n' > "$f"
check doctor_fails codex "$D3"
D4="$TMP/doc-codex2"; cp -R "$TMP/doc-codex-base" "$D4"
f="$D4/incident-cleanup/agents/openai.yaml"
printf 'policy:\n  allow_implicit_invocation: false\npolicy:\n  allow_implicit_invocation: true\n' > "$f"
check doctor_fails codex "$D4"
D5="$TMP/doc-claude3"; cp -R "$CLAUDE_TARGET" "$D5"
f="$D5/incident-cleanup/SKILL.md"
awk 'NR==2{print "\"disable-model-invocation\": false"} {print}' "$f" > "$f.t" && mv "$f.t" "$f"
check doctor_fails claude-code "$D5"
D6="$TMP/doc-codex3"; cp -R "$TMP/doc-codex-base" "$D6"
f="$D6/incident-cleanup/agents/openai.yaml"
printf '"policy": {allow_implicit_invocation: true}\n' >> "$f"
check doctor_fails codex "$D6"
D7="$TMP/doc-codex4"; cp -R "$TMP/doc-codex-base" "$D7"
f="$D7/incident-cleanup/agents/openai.yaml"
printf 'x: &a\n  allow: 1\n' >> "$f"
check doctor_fails codex "$D7"
D8="$TMP/doc-codex5"; cp -R "$TMP/doc-codex-base" "$D8"
f="$D8/incident-cleanup/agents/openai.yaml"
printf '? policy\n: {allow_implicit_invocation: true}\n' >> "$f"
check doctor_fails codex "$D8"
D9="$TMP/doc-claude4"; cp -R "$CLAUDE_TARGET" "$D9"
f="$D9/incident-cleanup/SKILL.md"
awk 'NR==2{print "\"disable-model-\\u0069nvocation\": false"} {print}' "$f" > "$f.t" && mv "$f.t" "$f"
check doctor_fails claude-code "$D9"
D10="$TMP/doc-claude5"; cp -R "$CLAUDE_TARGET" "$D10"
f="$D10/incident-cleanup/SKILL.md"
{ printf -- '---\nname: incident-cleanup\ndescription: "prefix\ndisable-model-invocation: true\n  suffix"\n---\n'; awk 'c>=2{print} /^---/{c++}' "$CLAUDE_TARGET/incident-cleanup/SKILL.md"; } > "$f"
check doctor_fails claude-code "$D10"
for badval in '|0' '>++' '- value'; do
  Dn="$TMP/doc-claude-val"; rm -rf "$Dn"; cp -R "$CLAUDE_TARGET" "$Dn"
  f="$Dn/incident-cleanup/SKILL.md"
  awk -v v="$badval" 'NR==2{print "extra: " v} {print}' "$f" > "$f.t" && mv "$f.t" "$f"
  check doctor_fails claude-code "$Dn"
done
"$ROOT/doctor.sh" --runtime codex --target "$TMP/doc-codex-base" > "$TMP/doc-ok.txt"
check grep -q 'Summary: 0 failure' "$TMP/doc-ok.txt"
check grep -q 'NOT tested here' "$TMP/doc-ok.txt"

# --- 失敗時: 旧版を残し、"Installed" を出さず、作業用ディレクトリを残さない ---
snapshot() { (cd "$1" && find . -type f -exec sha256sum {} + | LC_ALL=C sort | sha256sum | cut -c1-64); }
make_fake_root() {
  local d="$1"
  mkdir -p "$d/plugins"
  cp -R "$ROOT/adapters" "$d/"
  cp "$ROOT/install.sh" "$ROOT/doctor.sh" "$d/"
  cp -R "$ROOT/plugins/incident-skills" "$d/plugins/"
}
FAIL_TARGET="$TMP/fail-skills"
"$ROOT/install.sh" --runtime claude-code --target "$FAIL_TARGET" --apply > /dev/null
before="$(snapshot "$FAIL_TARGET")"

# (a) frontmatter の無い SKILL.md → メタデータを入れられないので中止
FAKE1="$TMP/fake1"; make_fake_root "$FAKE1"
sed -i '1d' "$FAKE1/plugins/incident-skills/skills/incident-cleanup/SKILL.md"
if "$FAKE1/install.sh" --runtime claude-code --target "$FAIL_TARGET" --apply --force > "$TMP/f1.txt" 2>&1; then check false; else check true; fi
if grep -q '^Installed' "$TMP/f1.txt"; then check false; else check true; fi
check test "$(snapshot "$FAIL_TARGET")" = "$before"
check test -z "$(find "$FAIL_TARGET" -maxdepth 1 -name '.incident-skills-stage.*')"

# (b) コピーに失敗（読めないファイル）→ 中止して旧版のまま
if [ "$(id -u)" -ne 0 ]; then
  FAKE2="$TMP/fake2"; make_fake_root "$FAKE2"
  chmod 000 "$FAKE2/plugins/incident-skills/skills/incident-containment/SKILL.md"
  if "$FAKE2/install.sh" --runtime claude-code --target "$FAIL_TARGET" --apply --force > "$TMP/f2.txt" 2>&1; then check false; else check true; fi
  chmod 644 "$FAKE2/plugins/incident-skills/skills/incident-containment/SKILL.md"
  if grep -q '^Installed' "$TMP/f2.txt"; then check false; else check true; fi
  check test "$(snapshot "$FAIL_TARGET")" = "$before"
  check test -z "$(find "$FAIL_TARGET" -maxdepth 1 -name '.incident-skills-stage.*')"
fi

# (b2) 切り替えた後で失敗（マニフェストを置けない）→ 切り替えた分を旧版へ戻す
mv "$FAIL_TARGET/.incident-skills-install.tsv" "$TMP/manifest.keep"
mkdir -p "$FAIL_TARGET/.incident-skills-install.tsv/block"
before_b2="$(snapshot "$FAIL_TARGET")"
if "$ROOT/install.sh" --runtime claude-code --target "$FAIL_TARGET" --apply --force > "$TMP/f2b.txt" 2>&1; then check false; else check true; fi
if grep -q '^Installed' "$TMP/f2b.txt"; then check false; else check true; fi
check test "$(snapshot "$FAIL_TARGET")" = "$before_b2"
check test -z "$(find "$FAIL_TARGET" -maxdepth 1 -name '.incident-skills-stage.*')"
check test -z "$(find "$FAIL_TARGET/incident-cleanup" -mindepth 1 -maxdepth 1 -name 'incident-*')"
rm -rf "$FAIL_TARGET/.incident-skills-install.tsv"; mv "$TMP/manifest.keep" "$FAIL_TARGET/.incident-skills-install.tsv"

# (c) 正常な --force は入れ替わり、作業用ディレクトリを残さない
"$ROOT/install.sh" --runtime claude-code --target "$FAIL_TARGET" --apply --force > "$TMP/f3.txt"
check grep -q '^Installed' "$TMP/f3.txt"
check test -z "$(find "$FAIL_TARGET" -maxdepth 1 -name '.incident-skills-stage.*')"
check grep -q '^disable-model-invocation: true$' "$FAIL_TARGET/incident-cleanup/SKILL.md"

printf '%d passed, %d failed\n' "$pass" "$fail"; [ "$fail" -eq 0 ]
