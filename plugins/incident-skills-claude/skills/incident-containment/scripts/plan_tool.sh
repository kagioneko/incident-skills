#!/usr/bin/env bash
#
# plan_tool.sh - 封じ込めプランの生成・検証
#
# 使い方:
#   plan_tool.sh id      <plan.json>
#       正規化して Plan ID (SHA-256) を出力する
#
#   plan_tool.sh verify  <plan.json> --plan-id <ID> \
#                        [--exec <apply.sh>] [--rollback <rollback.sh>]
#       Plan ID の一致、有効期限、status、実行スクリプトのハッシュを検証する
#
#   plan_tool.sh rules   <plan.json>
#       plan.rules から iptables コマンドを生成する（実行はしない）
#
#   plan_tool.sh seal    <plan.json> --exec <apply.sh> --rollback <rollback.sh>
#       実行/ロールバックスクリプトの SHA-256 を plan へ書き込み、Plan ID を再計算する
#
# なぜ必要か:
#   Plan ID による承認は SKILL.md に文章で定義されていたが、
#   正規化・照合・期限判定はモデルの計算に委ねられていた。
#   ハッシュ照合を人間や言語モデルが目視で行うのは、照合ではなく気分である。
#
# 依存: jq, sha256sum
#

set -uo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || die "jq が必要です"

# ---------------------------------------------------------------------
# 正規化: plan オブジェクトのみを、キー順固定・空白なしでシリアライズ
#   lifecycle（status / approved_at / executed_at）は可変なので除外する。
#   これを含めると、承認した瞬間に Plan ID が変わり、照合が必ず失敗する。
# ---------------------------------------------------------------------
canon() {
    jq -S -c '.plan' "$1" 2>/dev/null || die "plan オブジェクトを読めません: $1"
}

plan_id() {
    canon "$1" | tr -d '\n' | sha256sum | awk '{print $1}'
}

cmd_id() {
    [ -f "${1:-}" ] || die "plan.json がありません"
    plan_id "$1"
}

cmd_seal() {
    local pj="$1"; shift
    local ex="" rb=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --exec)     ex="$2"; shift 2 ;;
            --rollback) rb="$2"; shift 2 ;;
            *) die "不明なオプション: $1" ;;
        esac
    done
    [ -f "$ex" ] || die "実行スクリプトがありません: $ex"
    [ -f "$rb" ] || die "ロールバックスクリプトがありません: $rb"
    local eh rh tmp
    eh="$(sha256sum "$ex" | awk '{print $1}')"
    rh="$(sha256sum "$rb" | awk '{print $1}')"
    tmp="$(mktemp)"
    jq --arg e "$eh" --arg r "$rh" \
       '.plan.execution_bundle_sha256=$e | .plan.rollback_bundle_sha256=$r' \
       "$pj" > "$tmp" || die "plan の更新に失敗"
    mv "$tmp" "$pj"
    echo "execution_bundle_sha256=$eh"
    echo "rollback_bundle_sha256=$rh"
    echo "plan_id=$(plan_id "$pj")"
}

cmd_verify() {
    local pj="$1"; shift
    local want="" ex="" rb=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --plan-id)  want="$2"; shift 2 ;;
            --exec)     ex="$2";   shift 2 ;;
            --rollback) rb="$2";   shift 2 ;;
            *) die "不明なオプション: $1" ;;
        esac
    done
    [ -f "$pj" ] || die "plan.json がありません: $pj"
    [ -n "$want" ] || die "--plan-id は必須です"

    local fail=0

    # 1. Plan ID
    local got; got="$(plan_id "$pj")"
    if [ "$got" != "$want" ]; then
        echo "NG  Plan ID 不一致"
        echo "      承認された ID : $want"
        echo "      現在の ID     : $got"
        echo "      → プランが変更されています。実行しないでください。"
        fail=1
    else
        echo "OK  Plan ID 一致 ($got)"
    fi

    # 2. status
    local st; st="$(jq -r '.lifecycle.status // "missing"' "$pj")"
    case "$st" in
        proposed|approved) echo "OK  status=$st" ;;
        executed)   echo "NG  status=executed（既に実行済み）"; fail=1 ;;
        invalidated) echo "NG  status=invalidated（無効化済み）"; fail=1 ;;
        *) echo "NG  status が不正: $st"; fail=1 ;;
    esac

    # 3. 有効期限
    local exp now
    exp="$(jq -r '.plan.expires_at // empty' "$pj")"
    if [ -z "$exp" ]; then
        echo "NG  expires_at が未設定"
        fail=1
    else
        now="$(date -u +%s)"
        local expu; expu="$(date -u -d "$exp" +%s 2>/dev/null)" || { echo "NG  expires_at を解釈できません: $exp"; fail=1; expu=0; }
        if [ "$expu" -ne 0 ]; then
            if [ "$now" -gt "$expu" ]; then
                echo "NG  期限切れ (expires_at=$exp / now=$(date -u -Is))"
                echo "      → 最新の接続状態から再生成してください。"
                fail=1
            else
                echo "OK  有効期限内 (残り $(( (expu-now)/60 )) 分)"
            fi
        fi
    fi

    # 4. 実行スクリプトのハッシュ
    verify_bundle() {
        local file="$1" key="$2" label="$3"
        local want_h; want_h="$(jq -r ".plan.${key} // empty" "$pj")"
        if [ -z "$want_h" ]; then
            echo "NG  ${label}のハッシュが plan に未記録（seal を実行してください）"; return 1
        fi
        [ -f "$file" ] || { echo "NG  ${label}が見つかりません: $file"; return 1; }
        local got_h; got_h="$(sha256sum "$file" | awk '{print $1}')"
        if [ "$got_h" != "$want_h" ]; then
            echo "NG  ${label}が承認時と異なります"
            echo "      承認時: $want_h"
            echo "      現在  : $got_h"
            return 1
        fi
        echo "OK  ${label}のハッシュ一致"
        return 0
    }
    [ -n "$ex" ] && { verify_bundle "$ex" execution_bundle_sha256 "実行スクリプト" || fail=1; }
    [ -n "$rb" ] && { verify_bundle "$rb" rollback_bundle_sha256  "ロールバック"   || fail=1; }
    if [ -z "$ex" ] && [ -z "$rb" ]; then
        echo "--  スクリプトのハッシュ検証はスキップ（--exec / --rollback 未指定）"
    fi

    # 5. 維持経路の存在
    local keep; keep="$(jq -r '[.plan.preserve_cidrs_v4[]?, .plan.preserve_cidrs_v6[]?, .plan.preserve_interfaces[]?] | length' "$pj")"
    if [ "$keep" -eq 0 ]; then
        echo "NG  維持する経路が1つも指定されていません（適用すると復旧手段を失います）"
        fail=1
    else
        echo "OK  維持経路 $keep 件"
    fi

    echo
    if [ "$fail" -eq 0 ]; then
        echo "検証に合格しました。実行してよい状態です。"
        return 0
    fi
    echo "★ 検証に失敗しました。実行しないでください。"
    return 1
}

cmd_rules() {
    local pj="$1"
    [ -f "$pj" ] || die "plan.json がありません: $pj"
    # 各フィールドを許可された形だけに制限し、違反が1つでもあれば何も出力しない。
    # 出力する各引数はシェル用に引用し、コメントは制御文字を除いて別行の # 行にする。
    local out
    out="$(jq -r '
      def fail($i; $msg): error("rules[\($i)]: \($msg)");
      def str_or_null($v): ($v == null) or ($v | type == "string");
      def chk($i; $v; $re; $name):
        if $v == null then null
        elif ($v | type) == "string" and ($v | test($re)) then $v
        else fail($i; "\($name) が不正です: \($v | tojson)") end;
      def cidr4: "^([0-9]{1,3}\\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$";
      def cidr6: "^[0-9A-Fa-f:]{2,39}(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$";
      .plan.rules // [] | to_entries[] | .key as $i | .value as $r |
      (if $r.family == "ipv6" then "ip6tables"
       elif ($r.family // "ipv4") == "ipv4" then "iptables"
       else fail($i; "family は ipv4 / ipv6 のみです") end) as $t |
      (if $t == "ip6tables" then cidr6 else cidr4 end) as $cidr |
      (chk($i; $r.chain; "^[A-Za-z0-9_-]{1,28}$"; "chain") // fail($i; "chain は必須です")) as $chain |
      chk($i; $r.interface_in;  "^[A-Za-z0-9_.-]{1,15}\\+?$"; "interface_in")  as $iin |
      chk($i; $r.interface_out; "^[A-Za-z0-9_.-]{1,15}\\+?$"; "interface_out") as $iout |
      chk($i; $r.protocol; "^(tcp|udp|icmp|icmpv6|all)$"; "protocol") as $proto |
      chk($i; $r.source; $cidr; "source") as $src |
      chk($i; $r.destination; $cidr; "destination") as $dst |
      (if $r.destination_port == null then null
       elif ($r.destination_port | type) == "number"
            and ($r.destination_port | floor) == $r.destination_port
            and $r.destination_port >= 1 and $r.destination_port <= 65535
         then ($r.destination_port | tostring)
       else fail($i; "destination_port は 1〜65535 の整数です") end) as $port |
      (if $port != null and (($proto // "") | test("^(tcp|udp)$") | not)
       then fail($i; "destination_port には protocol tcp / udp が必要です") else . end) |
      (($r.conntrack_states // []) as $cs |
       if ($cs | type) == "array" and all($cs[]; type == "string" and test("^(NEW|ESTABLISHED|RELATED|INVALID|UNTRACKED)$"))
       then $cs else fail($i; "conntrack_states が不正です") end) as $states |
      (chk($i; $r.action; "^(ACCEPT|DROP|REJECT|RETURN|LOG)$"; "action") // fail($i; "action は必須です")) as $action |
      (if str_or_null($r.comment) then ($r.comment // "" | explode | map(if . < 32 or . == 127 then 32 else . end) | implode)
       else fail($i; "comment は文字列です") end) as $comment |
      (if $comment != "" then "# \($comment)" else empty end),
      ([ $t, "-A", $chain ]
        + (if $iin   then ["-i", $iin]   else [] end)
        + (if $iout  then ["-o", $iout]  else [] end)
        + (if $proto then ["-p", $proto] else [] end)
        + (if $src   then ["-s", $src]   else [] end)
        + (if $dst and $dst != "0.0.0.0/0" and $dst != "::/0" then ["-d", $dst] else [] end)
        + (if $port  then ["--dport", $port] else [] end)
        + (if ($states | length) > 0 then ["-m", "conntrack", "--ctstate", ($states | join(","))] else [] end)
        + ["-j", $action]
       | map(@sh) | join(" "))
    ' "$pj")" || die "rules の生成に失敗しました（上のエラーを確認してください）"
    echo "# plan.rules から生成（実行はしません。内容を確認してから使ってください）"
    printf '%s\n' "$out"
}

case "${1:-}" in
    id)     shift; cmd_id "$@" ;;
    verify) shift; cmd_verify "$@" ;;
    rules)  shift; cmd_rules "$@" ;;
    seal)   shift; cmd_seal "$@" ;;
    *) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
