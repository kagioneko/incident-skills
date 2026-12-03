#!/usr/bin/env bash
set -uo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
RUNTIME=auto
TARGET=""
MODE=dry-run
INCLUDE_PRIVILEGED=auto
FORCE=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [--runtime auto|claude-code|codex|antigravity]
                    [--target DIR] [--dry-run|--apply]
                    [--include-privileged] [--force]

Default behavior is dry-run. On runtimes where automatic-invocation controls
are unverified, only incident-response is installed unless
--include-privileged is explicitly supplied.
EOF
}
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --runtime) [ "$#" -ge 2 ] || die '--runtime requires a value'; RUNTIME=$2; shift 2 ;;
    --target) [ "$#" -ge 2 ] || die '--target requires a value'; TARGET=$2; shift 2 ;;
    --dry-run) MODE=dry-run; shift ;;
    --apply) MODE=apply; shift ;;
    --include-privileged) INCLUDE_PRIVILEGED=yes; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

detect_runtime() {
  found=""
  if [ -n "${CODEX_HOME:-}" ] || [ -d "${HOME}/.codex" ] || command -v codex >/dev/null 2>&1; then found="${found} codex"; fi
  if [ -d "${HOME}/.claude" ] || command -v claude >/dev/null 2>&1; then found="${found} claude-code"; fi
  if [ -d "${HOME}/.antigravity" ] || command -v antigravity >/dev/null 2>&1; then found="${found} antigravity"; fi
  set -- $found
  [ "$#" -eq 1 ] || {
    [ "$#" -eq 0 ] && die 'runtime could not be detected; pass --runtime and, if needed, --target'
    die "multiple runtimes detected:${found}; pass --runtime"
  }
  printf '%s\n' "$1"
}

[ "$RUNTIME" = auto ] && RUNTIME="$(detect_runtime)"
case "$RUNTIME" in claude-code|codex|antigravity) ;; *) die "unsupported runtime: $RUNTIME" ;; esac
ADAPTER="$ROOT/adapters/$RUNTIME/adapter.conf"
[ -f "$ADAPTER" ] || die "adapter not found: $ADAPTER"
# shellcheck disable=SC1090
. "$ADAPTER"
[ -n "$TARGET" ] || TARGET=$DEFAULT_SKILLS_DIR
[ -n "$TARGET" ] || die "$DISPLAY_NAME has no verified default skills directory; pass --target"
case "$TARGET" in /*) ;; *) die "target must be an absolute path: $TARGET" ;; esac
[ "$INCLUDE_PRIVILEGED" = auto ] && INCLUDE_PRIVILEGED=$DEFAULT_INSTALL_PRIVILEGED

skills="incident-response"
[ "$INCLUDE_PRIVILEGED" = yes ] && skills="$skills incident-containment incident-cleanup"
note "Runtime: $DISPLAY_NAME ($RUNTIME)"
note "Target:  $TARGET"
note "Mode:    $MODE"
note "Skills:  $skills"
note "Automatic-invocation control: $AUTO_INVOCATION_CONTROL"
[ "$INCLUDE_PRIVILEGED" = yes ] || note 'Safety: privileged skills are not installed.'

for skill in $skills; do
  src="$ROOT/plugins/incident-skills/skills/$skill"; dst="$TARGET/$skill"
  [ -f "$src/SKILL.md" ] || die "source skill missing: $src"
  if [ -e "$dst" ] && [ "$FORCE" -ne 1 ]; then die "destination exists: $dst"; fi
  if [ -e "$dst" ] && [ ! -f "$dst/.incident-skills-managed" ]; then die "refusing unmanaged destination: $dst"; fi
  note "PLAN copy $src -> $dst"
done

apply_runtime_metadata() {
  # 失敗したら非ゼロを返す（呼び出し側で中止して元に戻す）
  skill_name=$1
  skill_dir=$2
  if [ "$RUNTIME" = claude-code ] && [ "$skill_name" != incident-response ]; then
    metadata_tmp="$(mktemp "$skill_dir/.SKILL.md.XXXXXX")" || return 1
    # 1行目が "---" で始まる frontmatter の、閉じの "---" の直前に入れる。
    # 1行目が "---" でなければ frontmatter が無いとみなして失敗させる。
    awk 'BEGIN { separators=0; inserted=0 }
      NR == 1 && $0 !~ /^---[[:space:]]*$/ { exit 3 }
      /^---[[:space:]]*$/ && separators < 2 {
        separators++
        if (separators == 2) { print "disable-model-invocation: true"; inserted=1 }
      }
      { print }
      END { if (!inserted) exit 3 }
    ' "$skill_dir/SKILL.md" > "$metadata_tmp" || { rm -f -- "$metadata_tmp"; return 1; }
    # frontmatter が閉じていなければ行が入らない。黙って成功にしない
    grep -q '^disable-model-invocation: true$' "$metadata_tmp" || { rm -f -- "$metadata_tmp"; return 1; }
    mv -- "$metadata_tmp" "$skill_dir/SKILL.md" || { rm -f -- "$metadata_tmp"; return 1; }
  fi
  return 0
}

[ "$MODE" = apply ] || { note 'DRY-RUN complete; no files changed.'; exit 0; }
mkdir -p -- "$TARGET" || die "cannot create target: $TARGET"

# 1) 同じファイルシステム上の一時ディレクトリに新しい版を全部用意して検証する
# 2) 検証が済んでから、旧版を退避して新版へ切り替える
# 3) 途中で失敗したら、退避した旧版を戻し、非ゼロで終了する（"Installed" を出さない）
STAGE="$(mktemp -d "$TARGET/.incident-skills-stage.XXXXXX")" || die "mktemp failed in $TARGET"
SWITCHED=""
cleanup_stage() { [ -n "${STAGE:-}" ] && [ -d "$STAGE" ] && rm -rf -- "$STAGE"; }
rollback_and_die() {
  msg=$1
  for skill in $SWITCHED; do
    dst="$TARGET/$skill"
    # 新版を消せなかったら、旧版は退避先に残したまま失敗として報告する
    # （消し残しの中へ旧版を移動してしまわないように、mv -T で「その名前に置く」）
    if [ -e "$dst" ] && ! rm -rf -- "$dst"; then
      printf 'ERROR: could not remove new %s; previous version kept at %s\n' "$dst" "$STAGE/old/$skill" >&2
      continue
    fi
    if [ -e "$STAGE/old/$skill" ]; then
      mv -T -- "$STAGE/old/$skill" "$dst" || printf 'ERROR: could not restore %s (left at %s)\n' "$dst" "$STAGE/old/$skill" >&2
    fi
  done
  if [ -d "$STAGE/old" ] && [ -n "$(ls -A "$STAGE/old" 2>/dev/null)" ]; then
    printf 'ERROR: %s\nPrevious versions kept in %s\n' "$msg" "$STAGE/old" >&2
    exit 1
  fi
  cleanup_stage
  die "$msg (no changes left behind)"
}
trap 'cleanup_stage' EXIT

mkdir -p -- "$STAGE/new" "$STAGE/old" || rollback_and_die 'cannot prepare staging directory'
for skill in $skills; do
  src="$ROOT/plugins/incident-skills/skills/$skill"; new="$STAGE/new/$skill"
  cp -R -- "$src" "$new" || rollback_and_die "copy failed: $src"
  apply_runtime_metadata "$skill" "$new" || rollback_and_die "could not set runtime metadata for $skill"
  : > "$new/.incident-skills-managed" || rollback_and_die "could not mark $skill as managed"
  [ -f "$new/SKILL.md" ] || rollback_and_die "staged $skill has no SKILL.md"
  ( cd -- "$src" && find . -type f ) | while IFS= read -r f; do
    [ -f "$new/$f" ] || { printf 'missing %s\n' "$f"; exit 1; }
  done || rollback_and_die "staged $skill is incomplete"
done

tmp_manifest="$STAGE/manifest.tsv"
{
  printf 'schema_version\t1\nruntime\t%s\ninstalled_at_utc\t%s\n' "$RUNTIME" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  for skill in $skills; do printf 'skill\t%s\n' "$skill"; done
} > "$tmp_manifest" || rollback_and_die 'cannot write install manifest'

trap - EXIT
for skill in $skills; do
  dst="$TARGET/$skill"
  if [ -e "$dst" ]; then
    mv -T -- "$dst" "$STAGE/old/$skill" || rollback_and_die "cannot move aside previous $dst"
  fi
  SWITCHED="$SWITCHED $skill"
  mv -T -- "$STAGE/new/$skill" "$dst" || rollback_and_die "cannot install $dst"
done
mv -T -- "$tmp_manifest" "$TARGET/.incident-skills-install.tsv" || rollback_and_die 'cannot install manifest'
cleanup_stage || printf 'WARNING: could not remove staging directory %s\n' "$STAGE" >&2
note "Installed. Run: $ROOT/doctor.sh --runtime $RUNTIME --target $TARGET"
