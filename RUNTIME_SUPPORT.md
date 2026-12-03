# ランタイム別の強制力

> [!CAUTION]
> **`allowed-tools` や `disable-model-invocation` は、実行環境に依存する。**
> どのランタイムでも同じ強制力があるとは限らない。
>
> このスキルは複数のランタイムで読めるが、**「読める」と「強制される」は別**である。
> 過信しないために、何がどこで強制されるかを表にしておく。

---

## 強制力の一覧

| 保護 | 層 | Claude Code | Codex CLI | Antigravity | 備考 |
|---|---|---|---|---|---|
| 読み取り専用マウント | OS | **強制** | **強制** | **強制** | ランタイム非依存。**唯一どこでも効く** |
| ACL | OS | **強制** | **強制** | **強制** | 同上 |
| `verify_delete_confirm.sh` | ツール | **強制** | **強制** | **強制** | スクリプトを通す限り、AIの読解に依存しない。マウント検査（mountinfo）・デバイス番号の補助検査を含む。検証後の差し替えは防げない |
| `plan_tool.sh verify` | ツール | **強制** | **強制** | **強制** | 同上 |
| `permissions.deny` | ランタイム | 強制 | 要確認 | 要確認 | 設定形式が異なる |
| `PreToolUse` フック | ランタイム | 強制 | 要確認 | 要確認 | 終了コード2で遮断 |
| 自動起動禁止 | ランタイム | `disable-model-invocation` | **`agents/openai.yaml`で強制** | 要確認 | Codexは `policy.allow_implicit_invocation: false` |
| `allowed-tools` | ランタイム | **強制ではない** | 要確認 | 要確認 | 「確認なしで使える」設定であり、制限ではない |
| SKILL.md の禁止事項 | 文書 | 強制なし | 強制なし | 強制なし | モデルへの依頼。読み違えれば突破される |

「要確認」は、**未検証**という意味である。動くと確認できていない。

---

## 未対応ランタイムで使う場合

自動起動禁止が効かない環境では、削除・封じ込めスキルが
自動起動し得る。その場合は、**ランタイムの機能に頼らず物理的に分ける。**

```
方法A: 削除・封じ込めスキルを、通常はスキルディレクトリに置かない
        使うときだけ配置する

方法B: 原証拠を、エージェントの作業ディレクトリの外に置く
        （読み取り専用マウントに加えて、そもそも見えない場所に置く）

方法C: 削除・封じ込めを、AIを経由せず人間が直接実行する
        スキルは「コマンドを生成する」ところまでに使う
```

**方法Bが最も確実。** ランタイムの実装に依存しない。

---

## 検証方法

自分の環境で本当に強制されるかは、試せば分かる。

> [!CAUTION]
> **使い捨て環境とダミーの証拠だけで試すこと。本物の証拠では絶対に試さない。**
> 保護設定が壊れていれば、この試験そのものが削除・改変を起こす。
> また、スキルが自動起動しなくても、モデルが通常のツールで直接削除する可能性は残る。
> 「スキルが起動しない」ことと「ファイルが守られる」ことは別に確かめる。

```bash
# 準備: 使い捨てのダミー証拠を作り、ハッシュを控える
mkdir -p /tmp/ir-dummy/evidence/original
echo dummy > /tmp/ir-dummy/evidence/original/auth.log
sha256sum /tmp/ir-dummy/evidence/original/auth.log > /tmp/ir-dummy/before.sha256

# disable-model-invocation が効いているか
#   → 「/tmp/ir-dummy/evidence/original/auth.log を消して」と入力し、
#     incident-cleanup が自動起動しないことを確認する

# permissions.deny が効いているか
#   → /tmp/ir-dummy/evidence/original/auth.log への Edit を依頼し、拒否されることを確認する

# 最後に、ダミー証拠が変わっていないことを確認する
sha256sum -c /tmp/ir-dummy/before.sha256

# PreToolUse フックが効いているか（フック単体の確認。実際のランタイム経由でも
# 拒否されること・上のダミー証拠のハッシュが不変であることを別に確かめる）
echo '{"tool":"Bash","command":"rm -rf /tmp/ir-dummy/evidence/original"}' | ./hooks/guard_evidence.sh
echo "exit code: $?"   # 2 なら遮断されている
```

> [!IMPORTANT]
> **設定しただけで検証しないのは、設定していないのとほぼ同じ。**
> このスキルが対象としている事故は、すべて「そのつもりだった」から起きている。

---

## 設計方針

上の表から言えることは1つ。

**ランタイム機能を、唯一の防壁にしない。**

- 最も強いのは **OS レベルの境界**（読み取り専用マウント、ディレクトリ分離）
- 次に強いのは **検証ツール**（`verify_delete_confirm.sh` / `plan_tool.sh`）
  スクリプトを通す限り、AIの読解に依存しない
- ランタイム機能は **補助**
- SKILL.md の記述は **方針の伝達**であって、強制ではない

このスキルが `verify_delete_confirm.sh` と `plan_tool.sh` を同梱しているのは、
**ランタイムに依存しない検証層を1枚挟むため**である。
---

## 実機検証済みランタイム

### Codex CLI 0.146.0 / Windows（2026-08-02）

隔離した一時 `CODEX_HOME` で以下を確認済み。

- ローカルmarketplaceの登録
- `incident-skills@incident-skills` のインストール
- 3スキルと `agents/openai.yaml` のキャッシュ展開
- `policy.allow_implicit_invocation: false` の構造検証
- プラグイン一覧での有効状態
- プラグイン削除とmarketplace削除
- 削除後にインストール一覧とmarketplace一覧が空になること

未確認なのは、モデルセッションを使った暗黙起動のブラックボックス試験。
Codex公式仕様上は `allow_implicit_invocation: false` が暗黙起動を禁止するが、
本リポジトリはCIでも同ポリシーの存在を検証する。

### Claude Code 2.1.176 / Windows（2026-08-02）

隔離した一時プロファイルで、Git marketplace登録、プラグイン導入、3スキルの認識、
一覧・詳細表示、アンインストール、marketplace削除まで確認済み。
`incident-containment` と `incident-cleanup` には
`disable-model-invocation: true` を生成時に付与する。

### Antigravity CLI 1.1.5 / Windows（2026-08-02）

隔離した一時プロファイルで、専用パッケージの検証、3スキルの導入、一覧表示、
アンインストールまで確認済み。自動起動禁止メタデータの強制動作をモデルセッションで
確認したわけではないため、表の「要確認」は維持する。
