# LLMScan - AI Security Scanner

[![Visual Studio Marketplace](https://vsmarketplacebadges.dev/version/masahirocom.llm-security-scan.svg)](https://marketplace.visualstudio.com/items?itemName=masahirocom.llm-security-scan)
[![Downloads](https://vsmarketplacebadges.dev/downloads/masahirocom.llm-security-scan.svg)](https://marketplace.visualstudio.com/items?itemName=masahirocom.llm-security-scan)
[![Rating](https://vsmarketplacebadges.dev/rating-star/masahirocom.llm-security-scan.svg)](https://marketplace.visualstudio.com/items?itemName=masahirocom.llm-security-scan)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

[English](README.md) | 日本語

**AI & Web アプリケーション向け ローカル静的セキュリティ検査ツール**

LLMScan は、**Python**、**TypeScript**、**JavaScript**、**PHP** のコードを編集中にリアルタイム解析し、外部入力や LLM の応答が危険な処理へ到達する経路を波線で検出する VS Code 拡張機能です。

従来のインジェクション脆弱性（**OWASP Top 10**）に加え、LLM 固有のセキュリティ問題（**OWASP LLM Top 10 - LLM05: 不適切な出力処理**）を検出します。

解析はすべて手元のマシン上で完結（Tree-sitter WebAssembly 利用）し、**コードを外部サーバーへ一切送信しません**。信頼されていないワークスペースや社内閉域網でも安全に動作します。


## 任意の AI トリアージ — v2.1.0

通常の静的解析はローカルで完結し、API キーは不要です。AI トリアージは設定するまで無効で、信頼済みワークスペースで指摘ごとに手動実行した場合だけ通信します。CLI でも `--triage` を付けた場合のみ利用できます（v2.1.0、詳細は GitHub リポジトリの README を参照）。

1. **LLMScan: AI トリアージ設定（API キー / プロバイダ）** を実行します。OpenAI / Anthropic / Ollama を選び、契約・サーバーで利用できるモデル ID と完全な API URL を指定します。クラウドは HTTPS、ローカル Ollama は `http://127.0.0.1:11434/api/chat` が利用できます。OpenAI は Chat Completions JSON API、Anthropic は Messages、Ollama はネイティブ Chat に対応します。利用可能なモデルと料金はプロバイダに依存します。
2. API キーは VS Code の SecretStorage、プロバイダ・モデル・URL はリポジトリ設定から独立した拡張のグローバル状態に保存します。削除する場合は設定コマンドから **設定・キーを削除** を選びます。
3. サイドバーの指摘を右クリックし、**AI で指摘を精査・修正案をプレビュー** を選びます。送信先とマスク済み内容を確認して送信します。対象関数内の前後最大8行の短いコード片、指摘、経路メッセージのみを送信し、トップレベルでは対象行のみに制限します。ファイルパスのメタデータは含めません。既知のキー・認証情報代入・Bearer トークン・秘密鍵を可能な範囲でマスクしますが、完全ではありません。秘密情報が残っていないことを確認してください。プレビューの編集は送信内容に反映されないため、変更時はキャンセルして元コードを編集してください。
4. 判定（`true_positive`: 真の脆弱性、`false_positive`: 誤検知、`needs_review`: 要確認）と理由を確認します。修正案は Diff エディタで確認し、**修正案を適用** を選んだ場合だけ編集します。自動保存・実行はしません。元ファイルが変更されている場合は適用を拒否するため、再実行してください。対象行に秘密情報がマスクされた場合は、実際の認証情報をプレースホルダで上書きしないよう修正案の適用を提供しません。

AI の判定・修正は誤りやコード中の指示による影響を含む可能性があります。指摘・ベースラインは AI 判定によって自動変更・抑制しません。修正は必ずレビュー・再テストしてください。通信は30秒でタイムアウトします。認証・レート制限・API 障害時に元ファイルは変更しません。URL・モデル・キーを確認して再試行してください。ローカル運用ではローカル Ollama モデルとループバック URL を選択してください。外部エンドポイントへの送信データの扱いは各プロバイダの規約に従います。

---

## 🌟 主な機能

- **インジェクション脆弱性検出 (OWASP A05)**:
  SQL インジェクション（生クエリ・各種 ORM）、OS コマンドインジェクション（`exec`, `spawn`, `shell=True`）、コード実行（`eval`, `new Function`）、安全でないデシリアライズ（`pickle`, `unserialize`, `yaml.unsafe_load`）、XSS、テンプレートインジェクション（SSTI）、ファイルインクルード（パストラバーサル）。
- **OWASP LLM05（不適切な出力処理）& Agentic セキュリティの追跡**:
  OpenAI、Anthropic、Gemini、Ollama、LangChain、LlamaIndex、Vercel AI SDK 等の応答に加え、AI エージェントのツール呼び出し引数（`tool_call.function.arguments`, `tool_input`）や **Model Context Protocol (MCP)** のツール引数（`request.params.arguments`）を SQL・eval・シェル・innerHTML に渡している危険な箇所を特定。
- **OWASP LLM Top 10 (2025) の対応拡大 — v2.2.0**:
  LLM06 過剰な権限付与（`needsApproval`・`interrupt()` 等の承認なしにシェル・コード実行・ファイル書き込みを行うエージェントツール）、LLM07 システムプロンプト漏えい（接続文字列・パスワードの埋め込み）、LLM08 ベクトル/埋め込みの弱点（外部入力のベクトルストア投入・RAG メタデータフィルタへの使用）、LLM10 無制限な消費（`max_tokens` のない LLM API 呼び出し）を新たに検出。
- **LLM07 / LLM10 の検出強化 — v2.3.0**:
  LLM07 は文字列定数で定義したシステムプロンプト（`SYSTEM_PROMPT = "..."`）も追跡し、定義箇所で機密値を報告します。LLM10 は試行回数の上限がない再試行ループ（カウンタ比較のない `while True` / `while (true)` / `for (;;)`）内の LLM 呼び出しも検出します。VS Code の AI トリアージは CLI と同じ core の入力構築処理を使うようになりました。
- **依存パッケージの脆弱性ゼロ — v2.2.1**:
  ビルド・テスト用ツール（vitest 5、@vscode/vsce 4、esbuild 0.28）を更新し、`npm audit` の既知の脆弱性を 0 件にしました。
- **クロスファイル（複数ファイル間）汚染追跡 (`ProjectIndex`)**:
  ワークスペース内の各ファイルで定義された関数の要約（汚染源・無害化関数・危険なシンクラッパー）を自動インデックス化し、別ファイルのヘルパー関数をまたぐ `Source -> Cross-File Helper -> Sink` の経路を追跡。
- **サイドバー・データフローグラフ & アクティビティバー連携**:
  専用のアクティビティバーアイコン（`llm.svg`）、指摘件数バッジ、視覚的なフローチャートで汚染経路を確認しクリックで該当コード行へジャンプできる**データフローグラフパネル**（`$(type-hierarchy-sub)`）を搭載。
- **高精度な無害化判定**:
  Zod、Yup、Pydantic によるスキーマ検証、暗号学的ハッシュ（`hashlib`, `crypto.createHash`, `bin2hex`）、単項数値変換（`+x`, `Number()`, `int()`, `filter_var`）などを安全と自動判定。
- **充実したホバー解説 & 1クリック自動修正クイックフィックス**:
  波線にカーソルを合わせると、危険な理由・安全な書き方・OWASP / CWE リンクを表示。電球メニューから 1 クリックで安全なコードへの自動書き換え（`shell=False`、`ast.literal_eval`、`yaml.safe_load`、`textContent` 等）や理由付きの抑制コメント挿入が可能。
- **カスタムルール & ベースライン対応**:
  `.llmscan.yml` で独自の `sources`・`sinks`・`sanitizers` を定義可能。また `.llmscan-baseline.json` を作成することで既存の指摘を除外し、今後新しく混入した指摘だけを通知。

---

## 📖 使い方

| 機能 | 操作 |
|---|---|
| **リアルタイム診断** | 対象言語のファイルを開くと自動で解析。問題パネルやエディタ内に波線表示されます。 |
| **データフローグラフ表示** | サイドバーの各指摘にある `$(type-hierarchy-sub)` アイコンをクリックすると、視覚的なフローチャートが開き、各ノードをクリックして該当コード行へ移動できます。 |
| **経路の確認** | 指摘の「関連情報」に「入力の出どころ → 代入 → 危険な処理」の全ステップが表示されます。 |
| **詳細解説** | 波線にカーソルを合わせると、危険な理由・安全な書き方・CWE リンクを表示します。 |
| **1クリック自動修正** | 電球メニューから安全な関数・オプションへの自動置換や、抑制コメントの挿入を行えます。 |
| **AI修正用に一括コピー** | サイドバーの `$(copy)` ボタンをクリックすると、AI（Claude / ChatGPT / Copilot）向けの修正指示プロンプト付き Markdown がクリップボードにコピーされます。 |
| **レポートをタブで開く** | サイドバーの `$(output)` ボタンをクリックすると、指摘一覧レポートを新しい Markdown タブで閲覧・編集・保存できます。 |
| **スキャン結果のクリア** | サイドバーの `$(clear-all)` ボタンで、ワークスペース全体スキャンの結果をクリアし、現在開いているファイルのみの表示に戻せます。 |
| **全体スキャン** | サイドバーの「ワークスペース全体をスキャン」ボタンまたは `$(refresh)` ボタンを実行。 |
| **既存指摘の除外 / 解除** | 「ベースラインを作成」で既存の指摘を非表示に、「ベースラインを解除」で全指摘を再表示に戻せます。 |

---

## ⚙️ 設定

リポジトリ直下の `.llmscan.yml`（CLI と共通）または VS Code の設定（`settings.json`）で変更可能です：

```yaml
# .llmscan.yml
minConfidence: medium        # low | medium | high
failOn: high                 # CLI の失敗条件
baseline: .llmscan-baseline.json
exclude:
  - "**/tests/**"
  - "**/generated/**"
sanitizers:                  # 自作のエスケープ・検証関数（別ファイルで定義したもの）
  javascript: ["mySanitizer"]
  python: ["app.security.sanitize_query"]
  php: ["clean_input"]
sources:                     # 自作の外部入力・社内 LLM ラッパー等の汚染源
  python:
    - pattern: "my_llm.ask"
      kind: llm              # user | llm
      label: "社内 LLM 応答"
sinks:                       # 自作の危険な処理・シンク関数
  python:
    - pattern: "legacy_db.run_raw"
      ruleId: "PY-SQLI-001"
      category: sqli
      severity: high
```

### VS Code 設定項目
- `llmscan.enable`: LLMScan によるセキュリティ検査を有効にする（既定: `true`）
- `llmscan.minConfidence`: 表示する指摘の確信度の下限（`low`, `medium`, `high`）
- `llmscan.showBaselined`: ベースラインに登録済みの既存の指摘も表示する（既定: `false`）

---

## 🛡️ 検出ルール一覧

| ルール ID | カテゴリ | 重大度 |
|---|---|---|
| `{PY,JS,PHP}-SQLI-001` | SQL インジェクション | High |
| `{PY,JS,PHP}-CMDI-001` | OS コマンドインジェクション | Critical |
| `{PY,JS,PHP}-CODEI-001` | コード実行 (`eval` / `new Function`) | Critical |
| `{PY,JS,PHP}-DESER-001` | 安全でないデシリアライズ (`pickle`, `unserialize`) | High |
| `{PY,JS}-SSTI-001` | テンプレートインジェクション | High |
| `{PY,JS,PHP}-XSS-001` | クロスサイトスクリプティング (`innerHTML`, `echo`) | Medium |
| `PHP-FILEINC-001` | ファイルインクルード (`include`, `require`) | High |
| `{PY,JS,PHP}-SSRF-001` | SSRF・サーバーサイドリクエストフォージェリ (`fetch`, `requests.get`) | High |
| `{PY,JS,PHP}-PATH-001` | パストラバーサル (`fs.readFile`, `open`) | High |
| `LLM01-PROMPTI-001` | **OWASP LLM01** システムプロンプトインジェクション | High |
| `LLM02-SECRET-001` | **OWASP LLM02** ハードコードされた API キー・機密情報 | High |
| `LLM05-*-001` | **OWASP LLM05** 不適切な出力処理 | Critical / High |
| `LLM06-AGENCY-001` | **OWASP LLM06** 過剰な権限付与（承認なしの危険なツール処理、v2.2.0） | High |
| `LLM07-SYSLEAK-001` | **OWASP LLM07** システムプロンプトへの機密情報の埋め込み（定数経由を含む、v2.2.0 / v2.3.0） | High |
| `LLM08-VECTOR-001` | **OWASP LLM08** ベクトルストアへの未検証データ投入（v2.2.0） | Medium |
| `LLM10-UNBOUNDED-001` | **OWASP LLM10** 出力トークン上限のない / 上限なし再試行ループ内の LLM 呼び出し（v2.2.0 / v2.3.0） | Low |
| `LLMSCAN-SUPPRESS-001` | 理由のない抑制コメント | Low |

---

## 🔒 プライバシー保護

LLMScan は手元で Tree-sitter WebAssembly によりローカル完結でコードを解析します。**ソースコードやファイル名などの外部送信は一切行いません。**

---

## 📄 ライセンス

[Apache License 2.0](LICENSE)

