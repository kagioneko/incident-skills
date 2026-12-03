#!/usr/bin/env bash
#
# rehearse_containment.sh - 封じ込め手順の事前検証（避難訓練）
#
# 使い方:
#   bash rehearse_containment.sh
#       環境チェックのみ。ファイアウォールを変更しない。
#       問題が1件でもあれば exit 1（チェックに通ったときだけ exit 0）
#
#   bash rehearse_containment.sh --execute --apply <apply.sh> [--timeout <秒>]
#       書き込みテスト＋実際に適用してロールバックまで通す。★ 使い捨て環境専用
#       環境チェックに失敗した場合・隔離チェーンが既にある場合は、適用に進まない。
#       順序は「タイマー設置 → 稼働確認 → 適用 → 接続確認 → ロールバック →
#       消えたことの確認 → タイマー解除」。タイマーは自分のロールバックが
#       終わるまで解除しない（既定 300 秒、60〜1800 秒）。適用スクリプトには
#       タイマーの3分の1の時間制限をかけ、超えたら止めてから戻す。
#       ルール一覧を照会できない・ロールバックが失敗した場合は、タイマーを解除しない。
#
# なぜ必要か:
#   本スキルの iptables コードは査読を3周し、構文チェックも通したうえで、
#   初回実行時に実行者を締め出した。
#
#   原因は「受信側の許可漏れ」。SSH だけを考えて INPUT を絞った結果、
#   作業に使っていたツールが受信してくる接続まで落ちた。
#   送信側（curl）は通っていたため、切り分けにも時間がかかった。
#
#   ESTABLISHED,RELATED は「いま繋がっている接続」しか守らない。
#   新しく張られてくる接続は、すべて DROP に落ちる。
#
#   構文は正しく、論理も正しく、それでも動かなかった。
#   読んで分かる層と、走らせて分かる層は別だった。
#

set -u

usage_exit() {
    echo "使い方: bash rehearse_containment.sh [--execute --apply <apply.sh> [--timeout <秒>]]" >&2
    exit 2
}
MODE="check"
APPLY=""
TIMEOUT=300
while [ $# -gt 0 ]; do
    case "$1" in
        --execute) MODE="--execute"; shift ;;
        --apply)   [ $# -ge 2 ] || usage_exit; APPLY="$2"; shift 2 ;;
        --timeout) [ $# -ge 2 ] || usage_exit; TIMEOUT="$2"; shift 2 ;;
        *) usage_exit ;;
    esac
done
if [ "$MODE" = "--execute" ]; then
    [ -n "$APPLY" ] || { echo "--execute には --apply <適用スクリプト> が必要です" >&2; exit 2; }
    [ -f "$APPLY" ] && [ -r "$APPLY" ] || { echo "適用スクリプトを読めません: $APPLY" >&2; exit 2; }
    case "$TIMEOUT" in
        ''|*[!0-9]*) echo "--timeout は秒数（整数）で指定してください: $TIMEOUT" >&2; exit 2 ;;
    esac
    { [ "$TIMEOUT" -ge 60 ] && [ "$TIMEOUT" -le 1800 ]; } || {
        echo "--timeout は 60〜1800 秒にしてください: $TIMEOUT" >&2; exit 2; }
elif [ -n "$APPLY" ] || [ "$TIMEOUT" != "300" ]; then
    usage_exit
fi
FAIL=0
WARN_CONNTRACK=0

ok()   { echo "  [OK] $*"; }
warn() { echo "  [NG] $*"; FAIL=$((FAIL+1)); }
note() { echo "       $*"; }

echo "═══════════════════════════════════════════════"
echo " 封じ込め手順の事前検証"
echo " ホスト: $(hostname 2>/dev/null || echo unknown)"
echo " 日時  : $(date -Is)"
echo "═══════════════════════════════════════════════"
echo

# ---------------------------------------------------------------------
echo "=== 1. 必要なコマンド ==="
for c in iptables ip6tables ss ip timeout pgrep; do
    if command -v "$c" >/dev/null 2>&1; then ok "$c"; else warn "$c がありません"; fi
done
if command -v setsid >/dev/null 2>&1 && command -v nohup >/dev/null 2>&1; then
    ok "setsid / nohup（演習のデッドマンスイッチ用）"
else
    warn "setsid または nohup がありません（演習のデッドマンスイッチを端末から切り離せません）"
fi
if command -v at >/dev/null 2>&1 || command -v systemd-run >/dev/null 2>&1; then
    ok "at または systemd-run（本番のデッドマンスイッチ候補）"
else
    note "at も systemd-run もありません。本番では別の方法でタイマーを用意すること"
fi

# ---------------------------------------------------------------------
echo
echo "=== 2. conntrack（最重要）==="
if ! command -v iptables >/dev/null 2>&1; then
    warn "iptables が無いため検証できません"
    WARN_CONNTRACK=1
else
    lsmod 2>/dev/null | grep -qE 'nf_conntrack|xt_conntrack' \
        && ok "conntrack モジュールを検出" \
        || note "lsmod では conntrack を確認できず（組み込みの可能性あり）"

    # 既定モードではルールを作らない。マッチ拡張のヘルプが読めるかだけを見る（読み取りのみ）
    if iptables -m conntrack --help 2>/dev/null | grep -q -- '--ctstate'; then
        ok "conntrack マッチを利用できます（読み取りのみで確認）"
        note "→ 実際にルールを作れるかは --execute（使い捨て環境）で確認します"
    else
        warn "conntrack が使用できません"
        note "→ ESTABLISHED,RELATED による既存接続の保護が機能しません"
        note "→ この環境でホスト側隔離を行うと、自分のセッションごと切れます"
        WARN_CONNTRACK=1
    fi
fi

# ---------------------------------------------------------------------
echo
echo "=== 3. SSH ==="
if [ -n "${SSH_CONNECTION:-}" ]; then
    read -r CIP _ SIP SPORT <<< "$SSH_CONNECTION"
    ok "接続元 $CIP → サーバー $SIP:$SPORT"
    if [ "$SPORT" != "22" ]; then
        note "★ SSH ポートが 22 ではありません（$SPORT）"
        note "→ --dport 22 だけを許可すると再接続できません。ルールのポートを確認すること"
    fi
else
    note "SSH 経由ではありません（SSH_CONNECTION なし）"
    note "→ 本番では SSH_CONNECTION から接続元を取得すること"
    note "→ 侵害サーバー上の curl ifconfig.me はサーバー自身のIPを返す。使わない"
fi
if command -v sshd >/dev/null 2>&1; then
    sshd -T 2>/dev/null | grep -i '^port ' | sed 's/^/       実効: /' \
        || note "sshd -T を実行できません"
fi

# ---------------------------------------------------------------------
echo
echo "=== 4. インターフェース ==="
for i in lo tailscale0; do
    if ip link show "$i" >/dev/null 2>&1; then
        ok "$i 実在"
    else
        note "$i は存在しません"
        note "→ このIFを指すルールは作成できてもマッチしません（DROPに落ちます）"
    fi
done

# ---------------------------------------------------------------------
echo
echo "=== 5. IPv6 ==="
if ip -6 addr show scope global 2>/dev/null | grep -q inet6; then
    ok "グローバル IPv6 あり"
    note "→ IPv6 の許可元設定が必須。設定しないと IPv6 経由で締め出されます"
    ip -6 addr show scope global 2>/dev/null | grep inet6 | sed 's/^/       /'
else
    ok "グローバル IPv6 なし"
fi
if command -v ip6tables >/dev/null 2>&1; then
    ok "ip6tables 使用可能"
else
    warn "ip6tables がありません（IPv6 が素通しになります）"
fi

# ---------------------------------------------------------------------
echo
echo "=== 5b. 受信を必要とするもの（最重要）==="
if command -v ss >/dev/null 2>&1; then
    note "現在の待受ポートとプロセス:"
    ss -tlnp 2>/dev/null | sed 1d | awk '{print "       "$4" "$6}' | sort -u | head -20
    note ""
    note "確立している受信接続:"
    ss -tn state established 2>/dev/null | sed 1d | awk '{print "       "$3" <- "$4}' | sort -u | head -20
else
    warn "ss がないため受信サービスを列挙できません"
fi
note ""
note "★ これらのうち隔離後も必要なものを、必ずユーザーに選ばせること。"
note "  ESTABLISHED は既存接続しか守らない。新規の受信は全て落ちる。"
note "  監視 / 構成管理エージェント / LB / 管理プレーンからの接続が該当する。"

echo
echo "=== 6. 帯域外管理経路 ==="
note "以下は自動判定できません。手で確認してください:"
note "  □ 事業者のコンソール（VNC / シリアル）を開いた"
note "  □ そこからログインできた"
note "  □ ログイン用パスワードを控えてある"
note "     ※ 鍵認証のみだとコンソールから入れない場合があります"

# ---------------------------------------------------------------------
echo
echo "=== 7. 既存の隔離チェーン ==="
FOUND=0
for T in iptables ip6tables; do
    command -v "$T" >/dev/null 2>&1 || continue
    for C in IR_CONTAINMENT_IN IR_CONTAINMENT_OUT IR_CONTAINMENT_FWD; do
        if $T -nL "$C" >/dev/null 2>&1; then
            warn "$T に $C が残っています"
            FOUND=1
        fi
    done
done
[ "$FOUND" -eq 0 ] && ok "残骸なし"

# ---------------------------------------------------------------------
echo
echo "═══════════════════════════════════════════════"
if [ "$FAIL" -eq 0 ]; then
    echo " 環境チェック通過"
else
    echo " ★ $FAIL 件の問題があります（解消するまで実適用には進めません）"
fi
if [ "$WARN_CONNTRACK" -eq 1 ]; then
    cat <<'CTWARN'

 ───────────────────────────────────────────
  conntrack が使えない環境です
 ───────────────────────────────────────────
  ホスト側での隔離は推奨しません。

  取れる選択肢:
    A) 管理プレーン側（クラウドのセキュリティグループ等）から隔離する
       → ホスト上のファイアウォールを触らない。強く推奨
    B) 帯域外管理経路にログイン済みであることを確認したうえで、
       送信元IPを明示した ACCEPT ルールで組む
    C) 適用しない
CTWARN
fi
echo "═══════════════════════════════════════════════"

# =====================================================================
if [ "$MODE" != "--execute" ]; then
    echo
    echo "（--execute --apply <apply.sh> で実適用テストを行います。使い捨て環境でのみ実行してください）"
    [ "$FAIL" -eq 0 ] && exit 0
    exit 1
fi

# 検査に失敗したまま実適用へ進まない。
# 既存の隔離チェーンがある場合もここで止まる（演習のロールバックが
# 本物の隔離を解除してしまわないように）。
if [ "$FAIL" -ne 0 ]; then
    echo
    echo "★ 環境チェックに失敗したため、実適用テストは行いません。"
    exit 1
fi

cat <<'CONFIRM'

────────────────────────────────────────
 実適用テストを行います

 この操作は実際にファイアウォールを変更します。
 使い捨て環境（Docker / 破棄予定のVM）でのみ実行してください。

 本番サーバーで実行すると、接続が切れる可能性があります。
 特に conntrack が使えない環境では、ほぼ確実に切れます。
────────────────────────────────────────
CONFIRM

printf "続行するには REHEARSE-EXECUTE と入力: "
read -r ans
[ "$ans" = "REHEARSE-EXECUTE" ] || { echo "中止しました"; exit 1; }

# conntrack の書き込みテスト。自分専用の名前のチェーンを作れたときだけ使い、片付ける。
# 同名のチェーンが既にあれば作成に失敗するので、既存のチェーンには触れない。
CT_CHAIN="IR_CT_TEST_$$"
if iptables -N "$CT_CHAIN" 2>/dev/null; then
    if iptables -A "$CT_CHAIN" -m conntrack --ctstate ESTABLISHED -j RETURN 2>/dev/null; then
        ok "conntrack ルールを作成できました"
    else
        warn "conntrack ルールを作成できません。ホスト側隔離は推奨しません"
    fi
    iptables -F "$CT_CHAIN" 2>/dev/null
    iptables -X "$CT_CHAIN" 2>/dev/null
else
    warn "テスト用チェーン $CT_CHAIN を作成できません（権限不足か同名が既存）。中止します"
    exit 1
fi

# ロールバックとログは、自分だけが書ける新しい作業ディレクトリに置く（/tmp の固定名は使わない）
umask 077
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ir_rehearsal.XXXXXXXX")" || { echo "作業ディレクトリを作成できません。中止します" >&2; exit 1; }
chmod 700 "$WORK" || { echo "作業ディレクトリの権限を設定できません。中止します" >&2; exit 1; }
ROLLBACK="$WORK/rollback.sh"
LOG="$WORK/rehearsal.log"
{ printf '#!/usr/bin/env bash\nLOG=%q\n' "$LOG"; cat <<'RB'
set -u
for T in iptables ip6tables; do
    command -v "$T" >/dev/null 2>&1 || continue
    for PAIR in "INPUT:IR_CONTAINMENT_IN" "OUTPUT:IR_CONTAINMENT_OUT" "FORWARD:IR_CONTAINMENT_FWD"; do
        HOOK="${PAIR%%:*}"; CHAIN="${PAIR##*:}"
        n=0
        while $T -C "$HOOK" -j "$CHAIN" 2>/dev/null; do
            $T -D "$HOOK" -j "$CHAIN" 2>/dev/null || break
            n=$((n+1)); [ "$n" -gt 50 ] && break
        done
        $T -F "$CHAIN" 2>/dev/null
        $T -X "$CHAIN" 2>/dev/null
    done
done
echo "[$(date -Is)] 演習ロールバック完了" >> "$LOG"
RB
} > "$ROLLBACK" || { echo "ロールバックを書き出せません。中止します" >&2; exit 1; }
chmod 700 "$ROLLBACK"

# ---- 実適用 ----
# 1) タイマーを先に設置し、動いていることを確かめる
# 2) 適用する
# 3) 別端末からの接続を確かめてもらう
# 4) このスクリプト自身がロールバックし、チェーンが消えたことを確かめる
# 5) そのあとでタイマーを解除する（安全網は最後まで外さない）
#
# タイマーは setsid で端末のセッションから切り離す。
# ssh が切れてこのスクリプトが終了しても、タイマーは残って戻す。

chains_left() {
    # 各 family のルール一覧を取得できたときだけ「無い」と判定する。
    # 取得できなければ（ロック競合・権限・バックエンドの失敗）非ゼロを返す。
    local T C rules
    for T in iptables ip6tables; do
        command -v "$T" >/dev/null 2>&1 || continue
        if ! rules="$($T -w 5 -S 2>/dev/null)"; then
            echo "$T:照会失敗"
            return 1
        fi
        for C in IR_CONTAINMENT_IN IR_CONTAINMENT_OUT IR_CONTAINMENT_FWD; do
            if printf '%s\n' "$rules" | grep -qx -- "-N $C"; then echo "$T:$C"; fi
        done
    done
    return 0
}

echo
echo "デッドマンスイッチを設置します（${TIMEOUT}秒後に自動ロールバック）"
setsid nohup bash -c 'sleep "$1" && bash "$2"' rehearsal-deadman "$TIMEOUT" "$ROLLBACK" \
    >> "$LOG" 2>&1 < /dev/null &
DEADMAN=$!
sleep 1
if ! kill -0 "$DEADMAN" 2>/dev/null; then
    echo "★ デッドマンスイッチが起動していません。適用せずに中止します（ログ: $LOG）" >&2
    exit 1
fi
echo "  PID $DEADMAN で待機中（ログ: $LOG）"
echo "[$(date -Is)] デッドマン設置 pid=$DEADMAN timeout=${TIMEOUT}s" >> "$LOG"

cancel_deadman() {
    # setsid で新しいプロセスグループの先頭になっているので、グループごと止める
    kill -- "-$DEADMAN" 2>/dev/null || kill "$DEADMAN" 2>/dev/null
    echo "[$(date -Is)] デッドマン解除" >> "$LOG"
}

do_rollback() {
    if ! bash "$ROLLBACK"; then
        echo "★ ロールバックスクリプトが失敗しました。デッドマンスイッチは解除しません。" >&2
        return 1
    fi
    local left
    if ! left="$(chains_left)"; then
        echo "★ ルール一覧を照会できません（$left）。消えたか確認できないので、デッドマンスイッチは解除しません。" >&2
        return 1
    fi
    if [ -n "$left" ]; then
        echo "★ ロールバック後もチェーンが残っています: $left" >&2
        echo "  デッドマンスイッチは解除しません。手で確認してください。" >&2
        return 1
    fi
    echo "  [OK] 隔離チェーンが消えたことを確認しました"
    return 0
}

echo
echo "適用します: $APPLY"
echo "[$(date -Is)] 適用開始 $APPLY" >> "$LOG"
# 適用には時間制限をかける（タイマーの3分の1）。制限を超えたら適用を止めてから戻す。
# 制限がないと、タイマーが先に発火（空振り）したあとで隔離だけが入り得る。
APPLY_LIMIT=$(( TIMEOUT / 3 ))
APPLY_START=$(date +%s)
# timeout は自分のプロセスグループを作るので、そのグループ ID で適用側の子孫をまとめて止められる。
# 適用スクリプトが残したバックグラウンド処理が、ロールバックの後でルールを足すのを防ぐため、
# 終わり方（成功・失敗・時間切れ）にかかわらず、グループが空になったことを確かめてから先へ進む。
# 限界: 自分で新しいセッションを作って抜け出す（setsid・二重 fork）処理までは追えない。
timeout --kill-after=5 "$APPLY_LIMIT" bash "$APPLY" < /dev/null &
APPLY_PG=$!
wait "$APPLY_PG"; APPLY_RC=$?

# 0: グループにプロセスが残っている / 1: 空 / 2: 照会できない（pgrep の 2・3 等）
group_state() {
    pgrep -g "$APPLY_PG" >/dev/null 2>&1
    case $? in
        0) return 0 ;;
        1) return 1 ;;
        *) return 2 ;;
    esac
}
stop_apply_group() {
    local i st
    kill -TERM -- "-$APPLY_PG" 2>/dev/null
    for i in 1 2 3 4 5; do
        group_state; st=$?
        [ "$st" -eq 1 ] && return 0
        [ "$st" -eq 2 ] && break
        sleep 1
    done
    kill -KILL -- "-$APPLY_PG" 2>/dev/null
    for i in 1 2 3; do
        group_state; st=$?
        [ "$st" -eq 1 ] && return 0
        [ "$st" -eq 2 ] && return 2
        sleep 1
    done
    return 1
}
stop_apply_group; GST=$?
if [ "$GST" -ne 0 ]; then
    if [ "$GST" -eq 2 ]; then
        echo "★ 適用スクリプトのプロセスが残っていないか照会できません（pgrep の失敗）。" >&2
    else
        echo "★ 適用スクリプトのプロセスが残っています（グループ $APPLY_PG）。" >&2
    fi
    echo "  デッドマンスイッチは解除しません。ロールバックを試み、タイマーにも任せます。" >&2
    bash "$ROLLBACK" || true
    exit 1
fi

if [ "$APPLY_RC" -ne 0 ]; then
    echo "★ 適用スクリプトが失敗したか、${APPLY_LIMIT}秒以内に終わりませんでした（rc=$APPLY_RC）。ロールバックします。" >&2
    if do_rollback; then cancel_deadman; fi
    exit 1
fi
echo "[$(date -Is)] 適用終了" >> "$LOG"

# 接続確認の待ち時間は、適用にかかった時間を差し引き、タイマーより30秒早く終える
ANSWER_LIMIT=$(( TIMEOUT - ($(date +%s) - APPLY_START) - 30 ))
[ "$ANSWER_LIMIT" -ge 5 ] || ANSWER_LIMIT=5
echo
echo "→ 別端末から接続できるか、Tailscale 等の維持経路が生きているかを確認してください。"
echo "  確認できたら OK と入力（${ANSWER_LIMIT}秒以内）。入れない・分からない場合は NG。"
echo "  この端末が切れた場合は、何もせず待てば ${TIMEOUT} 秒後に自動で戻ります。"
ans=""
read -r -t "$ANSWER_LIMIT" ans || true
case "$ans" in
    OK) echo "[$(date -Is)] 接続確認 OK" >> "$LOG" ;;
    *)  echo "[$(date -Is)] 接続確認 OK 以外（'$ans'）" >> "$LOG"
        echo "  接続を確認できなかったものとして記録します。" ;;
esac

echo
echo "ロールバックします"
if do_rollback; then
    cancel_deadman
    echo
    echo "演習完了。結果を rehearsal.md の表に記録してください。"
    echo "演習ログ: $LOG"
    [ "$ans" = "OK" ] && exit 0
    exit 1
fi
echo "演習ログ: $LOG"
exit 1
