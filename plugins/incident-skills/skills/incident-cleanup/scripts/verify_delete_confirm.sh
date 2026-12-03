#!/usr/bin/env bash
#
# verify_delete_confirm.sh - DELETE-CONFIRM の機械検証
#
# 使い方:
#   verify_delete_confirm.sh --working-copy <DIR> --proposed <FILE> < confirm.txt
#
#   標準入力から DELETE-CONFIRM ブロックを受け取り、全パスを検証する。
#   すべて通れば、検証済みパスを1行ずつ標準出力へ書き、exit 0。
#   1件でも失敗したら、何も出力せず exit 1（部分実行を防ぐため）。
#
# 検証項目:
#   1. 1行目が DELETE-CONFIRM のみ
#   2. 絶対パス（相対パス・グロブ・チルダを拒否）
#   3. 通常ファイル（ディレクトリ・デバイス等を拒否）
#   4. シンボリックリンクでない
#   5. realpath 解決後も working-copy 配下
#   6. マウント境界の検査（下記「マウントの検査」）
#   7. 保護対象に該当しない
#   8. 提示済み一覧（--proposed、必須）に1行まるごと一致する
#
# パスの書き方:
#   各行はそのままの文字列で扱う（前後の空白を削らない）。
#   空白で始まる・終わる行、CR（\r）を含む行は、別のファイル名に
#   読み替えないよう、正規化せずに拒否する。
#
# マウントの検査:
#   - /proc/self/mountinfo を読み、working-copy 自身がマウントポイントで
#     ある場合と、配下にマウントポイントがある場合を拒否する。
#     同じファイルシステム内の bind mount はデバイス番号では区別できない
#     ため、こちらが主な検査になる。
#   - デバイス番号の比較は、別ファイルシステムへの越境を見つける補助。
#   - mountinfo を読めない環境では検査できないので、拒否する。
#
# 限界（このツールでは防げないこと）:
#   検証が終わってから実際に削除するまでの間に、別のプロセスが
#   ディレクトリを差し替えたりマウントしたりすると、検証結果は
#   意味を失う（TOCTOU）。working-copy への書き込み・マウントを
#   止めた状態で使い、出力されたパスはすぐに `rm --` で1件ずつ消すこと。
#
# なぜ必要か:
#   これらの規則は SKILL.md に文章で書かれていたが、
#   検証はモデルの読解に委ねられていた。
#   規則を読み違えれば、説明がどれだけ丁寧でも突破される。
#   機械が検証しない規則は、規則ではなく期待である。
#

set -uo pipefail

WORKING=""
PROPOSED=""
QUIET=0

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --working-copy) WORKING="${2:-}"; shift 2 ;;
        --proposed)     PROPOSED="${2:-}"; shift 2 ;;
        --quiet)        QUIET=1; shift ;;
        -h|--help)      usage ;;
        *) echo "REJECT: 不明なオプション: $1" >&2; exit 2 ;;
    esac
done

[ -n "$WORKING" ] || { echo "REJECT: --working-copy は必須です" >&2; exit 2; }
[ -n "$PROPOSED" ] || { echo "REJECT: --proposed は必須です（提示済み一覧との照合を省略できません）" >&2; exit 2; }
[ -f "$PROPOSED" ] && [ -r "$PROPOSED" ] || { echo "REJECT: 提示済み一覧を読めません: $PROPOSED" >&2; exit 2; }
[ -d "$WORKING" ] || { echo "REJECT: working-copy が存在しません: $WORKING" >&2; exit 2; }

WORKING_RP="$(realpath -e "$WORKING" 2>/dev/null)" || {
    echo "REJECT: working-copy を解決できません: $WORKING" >&2; exit 2; }
WORKING_DEV="$(stat -c %d "$WORKING_RP" 2>/dev/null)" || {
    echo "REJECT: working-copy のデバイス番号を取得できません" >&2; exit 2; }

# 保護対象（単独では削除させない）
PROTECTED_NAMES='^(\.bash_history|\.zsh_history|\.mysql_history|\.psql_history|known_hosts|authorized_keys|auth\.log|MANIFEST\.sha256|COLLECTION_GAPS\.txt|COLLECTION_METADATA\.txt|timeline_mac\.txt|all_authorized_keys\.txt)$'
PROTECTED_PATHS='(/ai_sessions/|/\.claude/|/\.codex/|/\.gemini/|/\.antigravity/)'

err() { [ "$QUIET" -eq 1 ] || echo "REJECT: $*" >&2; }

# working-copy 自身、またはその配下にあるマウントポイントを1行ずつ出力する。
# mountinfo を読めなければ非ゼロを返す（呼び出し側で拒否する）。
mounts_in_working() {
    local info=/proc/self/mountinfo line mp
    [ -r "$info" ] || return 2
    while IFS= read -r line; do
        # 5番目の欄がマウントポイント（空白等は \040 のような8進表記）
        mp="$(printf '%s\n' "$line" | awk '{print $5}')"
        mp="$(printf '%s' "$mp" | sed 's/\\\([0-7][0-7][0-7]\)/\\0\1/g')"
        mp="$(printf '%b' "$mp")"
        case "$mp" in
            "$WORKING_RP"|"$WORKING_RP"/*) printf '%s\n' "$mp" ;;
        esac
    done < "$info"
    return 0
}

check_mounts() {
    local found rc
    found="$(mounts_in_working)"; rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "REJECT: /proc/self/mountinfo を読めないため、マウント境界を検査できません" >&2
        return 1
    fi
    if [ -n "$found" ]; then
        {
            echo "REJECT: working-copy 自身または配下にマウントポイントがあります（bind mount の可能性）:"
            printf '  %s\n' "$found"
            echo "  マウントを外すか、通常のディレクトリへ複製した working-copy を使ってください。"
        } >&2
        return 1
    fi
    return 0
}

check_mounts || exit 2

# ---- 入力の読み取り ----
LINES=()
BADLINE=0
while IFS= read -r line || [ -n "$line" ]; do
    # 前後の空白や CR は削らない（別のファイル名に読み替えないため）。
    # 曖昧な行は拒否する。空行だけは読み飛ばす。
    case "$line" in
        *$'\r'*)
            err "CR（\\r）を含む行は受け付けません（改行コードを LF にしてください）"; BADLINE=1 ;;
        [[:space:]]*|*[[:space:]])
            err "空白で始まる、または空白で終わる行は受け付けません: '$line'"; BADLINE=1 ;;
    esac
    LINES+=("$line")
done
[ "$BADLINE" -eq 0 ] || { err "入力に曖昧な行があるため、バッチ全体を中止します"; exit 1; }

[ "${#LINES[@]}" -ge 2 ] || { err "入力が空、または対象がありません"; exit 1; }

# 1. ヘッダ
if [ "${LINES[0]}" != "DELETE-CONFIRM" ]; then
    err "1行目が 'DELETE-CONFIRM' ではありません: '${LINES[0]}'"
    exit 1
fi

TARGETS=()
for ((i=1; i<${#LINES[@]}; i++)); do
    [ -n "${LINES[$i]}" ] || continue
    TARGETS+=("${LINES[$i]}")
done
[ "${#TARGETS[@]}" -ge 1 ] || { err "削除対象が1件もありません"; exit 1; }

FAIL=0
VERIFIED=()

for p in "${TARGETS[@]}"; do
    # 2. 絶対パス / グロブ / チルダ
    case "$p" in
        /*) ;;
        *) err "絶対パスではない: $p"; FAIL=1; continue ;;
    esac
    case "$p" in
        *'*'*|*'?'*|*'['*|*'~'*|*'$'*|*'`'*)
            err "グロブ・チルダ・展開文字を含む: $p"; FAIL=1; continue ;;
    esac

    # 存在確認
    if [ ! -e "$p" ]; then
        err "存在しない: $p"; FAIL=1; continue
    fi

    # 4. シンボリックリンクでない（realpath より先に見る）
    if [ -L "$p" ]; then
        err "シンボリックリンクは対象にできない: $p"; FAIL=1; continue
    fi

    # 3. 通常ファイル
    if [ ! -f "$p" ]; then
        err "通常ファイルではない（ディレクトリは別手順）: $p"; FAIL=1; continue
    fi

    # 5. realpath 解決後も working-copy 配下
    rp="$(realpath -e "$p" 2>/dev/null)" || { err "解決できない: $p"; FAIL=1; continue; }
    case "$rp" in
        "$WORKING_RP"/*) ;;
        *) err "working-copy の外を指している: $p -> $rp"; FAIL=1; continue ;;
    esac

    # 6. 同一ファイルシステム（別ファイルシステムへの越境を見つける補助。
    #    同じファイルシステム内の bind mount は check_mounts で拒否する）
    dev="$(stat -c %d "$rp" 2>/dev/null)" || { err "デバイス番号を取得できない: $p"; FAIL=1; continue; }
    if [ "$dev" != "$WORKING_DEV" ]; then
        err "別マウントの実体を指している: $p (dev=$dev, working-copy dev=$WORKING_DEV)"
        FAIL=1; continue
    fi

    # 7. 保護対象
    base="$(basename "$rp")"
    if printf '%s' "$base" | grep -Eq "$PROTECTED_NAMES"; then
        err "保護対象（フォレンジック証拠）: $p"; FAIL=1; continue
    fi
    if printf '%s' "$rp" | grep -Eq "$PROTECTED_PATHS"; then
        err "保護対象（AIセッションログ配下）: $p"; FAIL=1; continue
    fi

    # 8. 提示済み一覧との照合（1行まるごと一致）
    if ! grep -Fxq -- "$p" "$PROPOSED" 2>/dev/null; then
        err "提示した一覧に含まれていない: $p"; FAIL=1; continue
    fi

    VERIFIED+=("$rp")
done

# 検査の間にマウントが増えていないかをもう一度確認する（差し替えを完全には防げない）
if [ "$FAIL" -eq 0 ]; then
    check_mounts || FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
    [ "$QUIET" -eq 1 ] || {
        echo "" >&2
        echo "★ 検証に失敗しました。バッチ全体を中止します。" >&2
        echo "  部分実行はしません。対象を修正して再度承認してください。" >&2
    }
    exit 1
fi

printf '%s\n' "${VERIFIED[@]}"
exit 0
