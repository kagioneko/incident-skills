#!/usr/bin/env bash
#
# plan_tool.sh - 封じ込めプランの生成・検証
#
# 使い方:
#   plan_tool.sh id      <plan.json>
#       正規化して Plan ID (SHA-256) を出力する
#
#   plan_tool.sh verify  <plan.json> --plan-id <ID> \
#                        [--exec <apply.sh>] [--rollback <rollback.sh>] [--for-apply]
#       Plan ID の一致、有効期限、status、実行スクリプトのハッシュを検証する
#       --for-apply なし: 提案の検査（status=proposed も通る。適用してよいという意味ではない）
#       --for-apply あり: 適用直前の検査。status=approved と、--exec / --rollback の
#                         両方のハッシュ一致を必須にする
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
# rules と verify で共通に使うアドレス・名前の検査（jq の関数定義）
#   正規表現は \A…\z で文字列全体を判定する（^ $ は行単位になり得るため）
JQ_LIB='
  def full($re): test("\\A(?:" + $re + ")\\z");
  # 数字の先頭ゼロは禁止（iptables は 010 を 8 進数、/024 を /20 と読むため、検査と実際がずれる）
  def dec3: full("0|[1-9][0-9]{0,2}");
  def valid_prefix($max):
    (. == null) or (dec3 and (tonumber <= $max));
  def ipv4: (split(".") | length == 4 and all(.[]; dec3 and (tonumber <= 255)));
  def ipv6:
    if full("[0-9A-Fa-f:]{2,39}") | not then false
    elif (split("::") | length) > 2 then false
    elif test("::") then
      (split("::") | map(if . == "" then [] else split(":") end)) as $parts |
      ($parts | add | length) <= 7 and all($parts[][]; full("[0-9A-Fa-f]{1,4}"))
    else (split(":") | length == 8 and all(.[]; full("[0-9A-Fa-f]{1,4}"))) end;
  def cidr($fam):
    (split("/")) as $p |
    ($p | length) <= 2 and
    (if $fam == "ipv6" then ($p[0] | ipv6) and ($p[1] | valid_prefix(128))
     else ($p[0] | ipv4) and ($p[1] | valid_prefix(32)) end);
  # Linux のインターフェース名として使えない "." と ".." は拒否する
  # 末尾の "+"（ワイルドカード）を含めて全体で15文字以内（IFNAMSIZ 16 − 終端）
  def ifname: full("[A-Za-z0-9_.-]{1,15}\\+?") and length <= 15 and . != "." and . != "..";
  # 有効期限はタイムゾーン付きの絶対日時だけ（"tomorrow" などの相対表現は検証のたびに期限が延びる）
  def rfc3339: full("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})");
'

# 入力は「JSON 文書がちょうど1つ」でなければならない。
#   jq は複数の文書を順に処理し、前の文書のエラーを後の文書の成功で上書きするため、
#   2つ目以降を混ぜると検証を素通りしたり、途中までの出力が成功扱いになったりする。
# "-" や "-x" で始まるパスは、jq に標準入力やオプションと解釈されないよう ./ を付ける。
#   $(...) で受け取ると末尾の改行が消えて別のファイルを指すので、変数をその場で書き換える。
#   使い方: local pj="${1:-}"; [ "${pj#-}" != "$pj" ] && pj="./$pj"
single_doc() {
    [ -f "${1:-}" ] || die "plan.json がありません: ${1:-}"
    [ "$(jq -s 'length' "$1" 2>/dev/null)" = "1" ] \
        || die "plan.json は JSON 文書を1つだけ含む必要があります: $1"
}

canon() {
    single_doc "$1"
    jq -S -c '.plan' "$1" 2>/dev/null || die "plan オブジェクトを読めません: $1"
}

plan_id() {
    # canon の失敗（不正な入力）をパイプで握りつぶさない。空文字列のハッシュを ID として返さない。
    local c
    c="$(canon "$1")" || exit 1
    printf '%s' "$c" | tr -d '\n' | sha256sum | awk '{print $1}'
}

# ファイルの「内容」の SHA-256。名前が "-" や "--help" でも内容を読む（引数で渡さない）。
hash_file() {
    local f="$1" h
    [ -f "$f" ] && [ -r "$f" ] || return 1
    h="$(sha256sum < "$f" | awk '{print $1}')" || return 1
    [[ "$h" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$h"
}

# verify は検査の途中でファイルを差し替えられても影響を受けないよう、一度だけ写した写しを検査する
SNAP=""
trap '[ -n "$SNAP" ] && rm -f "$SNAP"' EXIT

cmd_id() {
    local pj="${1:-}"
    [ "${pj#-}" != "$pj" ] && pj="./$pj"
    [ -f "$pj" ] || die "plan.json がありません"
    plan_id "$pj"
}

cmd_seal() {
    local pj="${1:-}"; shift
    [ "${pj#-}" != "$pj" ] && pj="./$pj"
    local ex="" rb=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --exec)     ex="$2"; shift 2 ;;
            --rollback) rb="$2"; shift 2 ;;
            *) die "不明なオプション: $1" ;;
        esac
    done
    single_doc "$pj"
    local eh rh tmp id
    eh="$(hash_file "$ex")" || die "実行スクリプトを読めません: $ex"
    rh="$(hash_file "$rb")" || die "ロールバックスクリプトを読めません: $rb"
    # 同じディレクトリの一時ファイルに書いてから置き換える。どの手順の失敗も成功扱いにしない。
    # 親ディレクトリも $(dirname) を使わずに取り出す（末尾の改行が消えて別の場所になるため）
    local dir
    case "$pj" in
        */*) dir="${pj%/*}"; [ -n "$dir" ] || dir="/" ;;
        *)   dir="." ;;
    esac
    tmp="$(mktemp "$dir/.plan_tool.XXXXXX")" || die "一時ファイルを作成できません"
    if ! jq --arg e "$eh" --arg r "$rh" \
            '.plan.execution_bundle_sha256=$e | .plan.rollback_bundle_sha256=$r' \
            "$pj" > "$tmp"; then
        rm -f "$tmp"; die "plan の更新に失敗しました"
    fi
    # 置き換える前に、書き出した内容が「JSON 1文書でハッシュが入っている」ことを確かめる
    if ! [ "$(jq -s --arg e "$eh" --arg r "$rh" \
              'length == 1 and .[0].plan.execution_bundle_sha256 == $e and .[0].plan.rollback_bundle_sha256 == $r' \
              "$tmp" 2>/dev/null)" = "true" ]; then
        rm -f "$tmp"; die "更新後の plan が不正です。元のファイルは変更していません: $pj"
    fi
    chmod --reference="$pj" "$tmp" 2>/dev/null || true
    if ! mv -f -- "$tmp" "$pj"; then
        rm -f "$tmp"; die "plan を書き込めません: $pj"
    fi
    id="$(plan_id "$pj")" || die "Plan ID を計算できません: $pj"
    echo "execution_bundle_sha256=$eh"
    echo "rollback_bundle_sha256=$rh"
    echo "plan_id=$id"
}

cmd_verify() {
    local pj="${1:-}"; shift
    [ "${pj#-}" != "$pj" ] && pj="./$pj"
    local want="" ex="" rb="" for_apply=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --plan-id)  want="$2"; shift 2 ;;
            --exec)     ex="$2";   shift 2 ;;
            --rollback) rb="$2";   shift 2 ;;
            --for-apply) for_apply=1; shift ;;
            *) die "不明なオプション: $1" ;;
        esac
    done
    single_doc "$pj"
    [ -n "$want" ] || die "--plan-id は必須です"
    SNAP="$(mktemp)" || die "一時ファイルを作成できません"
    cat -- "$pj" > "$SNAP" || die "plan.json を読めません: $pj"
    pj="$SNAP"
    single_doc "$pj"

    local fail=0
    if [ "$for_apply" -eq 1 ]; then
        echo "== 適用直前の検査（--for-apply）=="
    else
        echo "== 提案の検査（適用してよいかの判定ではありません。適用直前は --for-apply）=="
    fi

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
    # 値の判定は jq の中で文字列全体を完全一致させる（"approved\n" などを通さない）
    local st; st="$(jq -r '.lifecycle.status as $s |
        if $s == null then "missing"
        elif ($s | type) == "string" and ($s | test("\\A(proposed|approved|executed|invalidated)\\z")) then $s
        else "invalid" end' "$pj")"
    case "$st" in
        approved) echo "OK  status=$st" ;;
        proposed)
            if [ "$for_apply" -eq 1 ]; then
                echo "NG  status=proposed（まだ承認されていません。適用直前の検査には approved が必要）"; fail=1
            else
                echo "OK  status=proposed（提案として整合。承認後に --for-apply で再検査すること）"
            fi ;;
        executed)   echo "NG  status=executed（既に実行済み）"; fail=1 ;;
        invalidated) echo "NG  status=invalidated（無効化済み）"; fail=1 ;;
        *) echo "NG  status が不正: $st"; fail=1 ;;
    esac

    # 3. 有効期限
    local exp now
    exp="$(jq -r "$JQ_LIB"'if (.plan.expires_at | type) == "string" and (.plan.expires_at | rfc3339) then .plan.expires_at else empty end' "$pj")"
    if [ -z "$exp" ]; then
        echo "NG  expires_at が未設定か、タイムゾーン付きの絶対日時（例: 2026-12-01T00:00:00Z）ではありません"
        fail=1
    else
        now="$(date -u +%s)"
        local expu
        # 解釈の成否と時刻の値を分けて扱う（1970-01-01 = 0 も期限として比較する）
        if ! expu="$(date -u -d "$exp" +%s 2>/dev/null)" || [ -z "$expu" ]; then
            echo "NG  expires_at を解釈できません: $exp"
            fail=1
        elif [ "$now" -ge "$expu" ]; then
            echo "NG  期限切れ (expires_at=$exp / now=$(date -u -Is))"
            echo "      → 最新の接続状態から再生成してください。"
            fail=1
        else
            echo "OK  有効期限内 (残り $(( (expu-now)/60 )) 分)"
        fi
    fi

    # 4. 実行スクリプトのハッシュ
    verify_bundle() {
        local file="$1" key="$2" label="$3"
        local want_h; want_h="$(jq -r --arg k "$key" 'if (.plan[$k] | type) == "string" then .plan[$k] else empty end' "$pj")"
        local want_ok; want_ok="$(jq -r --arg k "$key" '(.plan[$k] | type) == "string" and (.plan[$k] | test("\\A[0-9a-f]{64}\\z"))' "$pj")"
        if [ -z "$want_h" ]; then
            echo "NG  ${label}のハッシュが plan に未記録（seal を実行してください）"; return 1
        fi
        if [ "$want_ok" != "true" ] || ! [[ "$want_h" =~ ^[0-9a-f]{64}$ ]]; then
            echo "NG  plan に記録された${label}のハッシュが SHA-256 の形式ではありません"; return 1
        fi
        local got_h; got_h="$(hash_file "$file")" || { echo "NG  ${label}を読めません: $file"; return 1; }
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
    if [ "$for_apply" -eq 1 ]; then
        [ -n "$ex" ] || { echo "NG  --for-apply では --exec（実行スクリプト）の指定が必須です"; fail=1; }
        [ -n "$rb" ] || { echo "NG  --for-apply では --rollback（ロールバック）の指定が必須です"; fail=1; }
    elif [ -z "$ex" ] && [ -z "$rb" ]; then
        echo "--  スクリプトのハッシュ検証はスキップ（--exec / --rollback 未指定）"
    elif [ -z "$ex" ] || [ -z "$rb" ]; then
        echo "--  片方のスクリプトのハッシュ検証はスキップ（適用直前は --for-apply で両方を検証すること）"
    fi

    # 5. 維持経路の存在
    #   各フィールドは省略か配列のみ。要素は v4/v6 の CIDR・インターフェース名として正しいものだけを数え、
    #   不正な要素が1つでもあれば不合格にする（null や "not-a-cidr" を件数に入れない）。
    local keep
    keep="$(jq -r "$JQ_LIB"'
      def items($k; f):
        .plan[$k] as $v |
        if $v == null then {n: 0, bad: 0}
        elif ($v | type) != "array" then {n: 0, bad: 1}
        else {n: ($v | length),
              bad: ([$v[] | select((type != "string") or (f | not))] | length)} end;
      [ items("preserve_cidrs_v4"; cidr("ipv4")),
        items("preserve_cidrs_v6"; cidr("ipv6")),
        items("preserve_interfaces"; ifname) ] |
      if (map(.bad) | add) > 0 then "invalid" else (map(.n) | add | tostring) end
    ' "$pj")" || keep="invalid"
    if [ "$keep" = "invalid" ]; then
        echo "NG  維持経路に不正な値があります（preserve_cidrs_v4 / preserve_cidrs_v6 / preserve_interfaces を確認）"
        fail=1
    elif [ "$keep" -eq 0 ]; then
        echo "NG  維持する経路が1つも指定されていません（適用すると復旧手段を失います）"
        fail=1
    else
        echo "OK  維持経路 $keep 件"
    fi

    # 6. rules の形式（rules サブコマンドと同じ検査）
    if ( cmd_rules "$pj" ) >/dev/null 2>&1; then
        echo "OK  rules の形式"
    else
        echo "NG  rules に不正な値があります（plan_tool.sh rules で詳細を確認）"
        fail=1
    fi

    echo
    if [ "$fail" -eq 0 ]; then
        if [ "$for_apply" -eq 1 ]; then
            echo "適用直前の検査に合格しました（Plan ID・status=approved・有効期限・維持経路の指定・"
            echo "rules の形式・実行/ロールバック両方のハッシュ）。"
        else
            echo "提案の検査に合格しました（Plan ID・status・有効期限・維持経路の指定・rules の形式、"
            echo "および指定されたスクリプトのハッシュ）。これは適用してよいという判定ではありません。"
            echo "承認後、適用直前に --for-apply を付けて再検査してください。"
        fi
        echo "このツールは、維持経路が rules や実際の通信で通ることまでは確かめません"
        echo "（件数と書式だけを見ます）。適用前の演習と、デッドマンスイッチで確認してください。"
        return 0
    fi
    echo "★ 検証に失敗しました。実行しないでください。"
    return 1
}

cmd_rules() {
    local pj="${1:-}"
    [ "${pj#-}" != "$pj" ] && pj="./$pj"
    single_doc "$pj"
    # 各フィールドを許可された形だけに制限し、違反が1つでもあれば何も出力しない。
    #   - 正規表現は \A…\z で文字列全体を判定する（^ $ は行単位になり得るため）
    #   - 省略（null）と型違い（false など）を区別する（// は false も置き換えるので使わない）
    #   - IPv4 は各オクテット 0〜255、IPv6 は区切りと :: の数まで検査する
    # 出力する各引数はシェル用に引用し、コメントは制御文字を除いて別行の # 行にする。
    local out
    out="$(jq -r "$JQ_LIB"'
      def fail($i; $msg): error("rules[\($i)]: \($msg)");
      def chk($i; $v; $re; $name):
        if $v == null then null
        elif ($v | type) == "string" and ($v | full($re)) then $v
        else fail($i; "\($name) が不正です: \($v | tojson)") end;
      def chk_cidr($i; $v; $fam; $name):
        if $v == null then null
        elif ($v | type) == "string" and ($v | cidr($fam)) then $v
        else fail($i; "\($name) が不正な \($fam) アドレスです: \($v | tojson)") end;
      (.plan.rules) as $rules |
      (if $rules == null then [] elif ($rules | type) == "array" then $rules
       else error("plan.rules は配列でなければなりません") end) |
      to_entries[] | .key as $i | .value as $r |
      (if ($r | type) != "object" then fail($i; "ルールはオブジェクトでなければなりません") else . end) |
      # 知らない項目は黙って無視しない（例: destination_ports の誤記でポート制限が消える）
      (($r | keys) - ["family", "hook", "chain", "interface_in", "interface_out", "protocol", "source",
                      "destination", "destination_port", "source_port", "conntrack_states", "action", "comment"]) as $unknown |
      (if ($unknown | length) > 0 then fail($i; "未対応の項目があります: \($unknown | join(", "))") else . end) |
      (if $r.family == null or $r.family == "ipv4" then "ipv4"
       elif $r.family == "ipv6" then "ipv6"
       else fail($i; "family は ipv4 / ipv6 のみです") end) as $fam |
      (if $fam == "ipv6" then "ip6tables" else "iptables" end) as $t |
      (if $r.chain == null then fail($i; "chain は必須です")
       else chk($i; $r.chain; "[A-Za-z0-9_-]{1,28}"; "chain") end) as $chain |
      def chk_if($i; $v; $name):
        if $v == null then null
        elif ($v | type) == "string" and ($v | ifname) then $v
        else fail($i; "\($name) が不正です: \($v | tojson)") end;
      chk_if($i; $r.interface_in;  "interface_in")  as $iin |
      chk_if($i; $r.interface_out; "interface_out") as $iout |
      (if $r.hook == null then null
       elif ($r.hook | type) == "string" and ($r.hook | full("INPUT|OUTPUT|FORWARD")) then $r.hook
       else fail($i; "hook は INPUT / OUTPUT / FORWARD のみです") end) as $hook |
      # 組み込みチェーンなら chain が、独自チェーンなら hook が、パケットの向きを決める
      (if ($chain | full("INPUT|OUTPUT|FORWARD")) then
         (if $hook != null and $hook != $chain then fail($i; "hook と chain が食い違っています") else $chain end)
       else $hook end) as $dir |
      (if $dir == "INPUT" and $iout != null then fail($i; "INPUT では interface_out は使えません")
       elif $dir == "OUTPUT" and $iin != null then fail($i; "OUTPUT では interface_in は使えません")
       else . end) |
      chk($i; $r.protocol; "tcp|udp|icmp|icmpv6|all"; "protocol") as $proto |
      chk_cidr($i; $r.source; $fam; "source") as $src |
      chk_cidr($i; $r.destination; $fam; "destination") as $dst |
      (if $r.destination_port == null then null
       elif ($r.destination_port | type) == "number"
            and ($r.destination_port | floor) == $r.destination_port
            and $r.destination_port >= 1 and $r.destination_port <= 65535
         then ($r.destination_port | floor | tostring)
       else fail($i; "destination_port は 1〜65535 の整数です") end) as $port |
      (if $port != null and ($proto != "tcp" and $proto != "udp")
       then fail($i; "destination_port には protocol tcp / udp が必要です") else . end) |
      (if $r.source_port == null then null
       elif ($r.source_port | type) == "number"
            and ($r.source_port | floor) == $r.source_port
            and $r.source_port >= 1 and $r.source_port <= 65535
         then ($r.source_port | floor | tostring)
       else fail($i; "source_port は 1〜65535 の整数です") end) as $sport |
      (if $sport != null and ($proto != "tcp" and $proto != "udp")
       then fail($i; "source_port には protocol tcp / udp が必要です") else . end) |
      (if $r.conntrack_states == null then []
       elif ($r.conntrack_states | type) == "array"
            and all($r.conntrack_states[]; type == "string" and full("NEW|ESTABLISHED|RELATED|INVALID|UNTRACKED"))
         then $r.conntrack_states
       else fail($i; "conntrack_states が不正です") end) as $states |
      (if $r.action == null then fail($i; "action は必須です")
       else chk($i; $r.action; "ACCEPT|DROP|REJECT|RETURN|LOG"; "action") end) as $action |
      (if $r.comment == null then ""
       elif ($r.comment | type) == "string"
         then ($r.comment | explode | map(if . < 32 or . == 127 then 32 else . end) | implode)
       else fail($i; "comment は文字列です") end) as $comment |
      (if $comment != "" then "# \($comment)" else empty end),
      ([ $t, "-A", $chain ]
        + (if $iin   then ["-i", $iin]   else [] end)
        + (if $iout  then ["-o", $iout]  else [] end)
        + (if $proto then ["-p", $proto] else [] end)
        + (if $src   then ["-s", $src]   else [] end)
        + (if $dst and $dst != "0.0.0.0/0" and $dst != "::/0" then ["-d", $dst] else [] end)
        + (if $sport then ["--sport", $sport] else [] end)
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
