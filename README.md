# LLMScan - AI Security Scanner

[![Visual Studio Marketplace](https://vsmarketplacebadges.dev/version/masahirocom.llm-security-scan.svg)](https://marketplace.visualstudio.com/items?itemName=masahirocom.llm-security-scan)
[![Downloads](https://vsmarketplacebadges.dev/downloads/masahirocom.llm-security-scan.svg)](https://marketplace.visualstudio.com/items?itemName=masahirocom.llm-security-scan)
[![Rating](https://vsmarketplacebadges.dev/rating-star/masahirocom.llm-security-scan.svg)](https://marketplace.visualstudio.com/items?itemName=masahirocom.llm-security-scan)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

English | [日本語 (Japanese)](README.ja.md)

Provided by [AntenneFrance](https://app.antennefrance.com/security). See our other security tools on the [AntenneFrance Security page](https://app.antennefrance.com/security).

**Local Static Application Security Testing (SAST) for AI & Web Applications**

LLMScan is a high-performance local static security scanner and VS Code extension for **Python**, **TypeScript**, **JavaScript**, and **PHP**. It detects both traditional injection vulnerabilities (**OWASP Top 10**) and LLM-specific application threats (**OWASP LLM Top 10 - LLM05: Insecure Output Handling**).

Static scans run **100% locally** using Tree-sitter WebAssembly parsers. No telemetry is sent. Optional AI triage sends a reviewed, masked snippet only after your explicit confirmation (see below).


## Optional AI triage — v2.1.0

Static analysis remains local and works without an API key. Optional AI triage is disabled until configured, requires a trusted workspace, and never runs automatically. The CLI uses AI only with `--triage` (v2.1.0; see CLI Usage).

1. Run **LLMScan: Configure AI Triage (API Key / Provider)**. Select OpenAI, Anthropic or Ollama, enter a model ID supported by your account/server, and confirm the complete API endpoint URL. Cloud endpoints require HTTPS; local Ollama can use `http://127.0.0.1:11434/api/chat`. OpenAI uses the Chat Completions JSON API; Anthropic uses Messages; Ollama uses native Chat. Model access and API charges depend on your provider.
2. API keys are kept in VS Code SecretStorage. Provider, model and endpoint are stored in extension global state, independent of repository settings. To remove them, rerun configuration and choose **Delete configuration and keys**.
3. Right-click a sidebar finding and choose **Triage Finding with AI / Preview Patch**. Inspect the preview and confirm sending to the displayed endpoint. The payload contains the finding, trace messages and a short snippet bounded to its enclosing function (up to eight surrounding lines on each side); top-level findings send target lines only. File path metadata is omitted. Known keys, credential assignments, bearer tokens and private-key blocks are masked on a best-effort basis; inspect for remaining sensitive content. Editing the preview does not alter the payload: cancel and edit the source instead.
4. Read the advisory verdict (`true_positive`, `false_positive`, `needs_review`) and reasoning. Review the proposed change in VS Code's Diff editor, then explicitly choose **Apply proposed patch**. Nothing is saved or executed automatically. Changed source documents are rejected; rerun triage. Patches involving masked target secrets are withheld to avoid overwriting real credentials with placeholders.

AI output can be incorrect or manipulated by source comments. Findings and baselines are never automatically suppressed or changed by the verdict. Re-test and review every patch. Requests time out after 30 seconds. Authentication, rate-limit and provider failures leave your source untouched; check the configured URL, model and key before retrying. For local operation use a locally hosted Ollama model and loopback endpoint; remote endpoints follow their provider's data policies.

---

## 🌟 Key Features

- **Injection Vulnerability Detection (OWASP A05)**:
  Detects SQL Injection (raw queries & ORMs), OS Command Injection (`exec`, `spawn`, `shell=True`), Code Injection (`eval`, `new Function`), Insecure Deserialization (`pickle`, `yaml.unsafe_load`, `unserialize`), Cross-Site Scripting (XSS), Server-Side Template Injection (SSTI), and File Inclusion / Path Traversal.
- **OWASP LLM05 (Insecure Output Handling) & Agentic Security**:
  Traces data flow from LLM model outputs (OpenAI, Anthropic, Gemini, Ollama, LangChain, LlamaIndex, Vercel AI SDK) as well as AI agent tool calls (`tool_call.function.arguments`, `tool_input`) and **Model Context Protocol (MCP)** tool handlers (`request.params.arguments`) directly to dangerous sinks (such as dynamic execution, database queries, and raw HTML rendering).
- **OWASP LLM Top 10 (2025) coverage — v2.2.0**:
  Adds LLM06 Excessive Agency (agent tools that run shell / code / file writes without `needsApproval`, `interrupt()` or a confirmation step), LLM07 System Prompt Leakage (connection strings or passwords in system prompts), LLM08 Vector & Embedding Weaknesses (untrusted input indexed into vector stores or used as RAG metadata filters), and LLM10 Unbounded Consumption (direct LLM API calls without `max_tokens`).
- **Deeper LLM07 / LLM10 checks — v2.3.0**:
  LLM07 now follows system prompts defined as string constants (`SYSTEM_PROMPT = "..."`) and reports the secret at its definition. LLM10 also flags LLM calls inside retry loops with no attempt limit (`while True` / `while (true)` / `for (;;)` without a counter check). VS Code AI triage now builds its request through the same core logic as the CLI.
- **Dependency security — v2.2.1**:
  Build and test toolchain updated (vitest 5, @vscode/vsce 4, esbuild 0.28) so `npm audit` reports 0 known vulnerabilities.
- **Intelligent Taint & Sanitizer Algebra**:
  Recognizes safe validation barriers including **Zod** schema parsing, **Yup**, **Pydantic** validation, cryptographic hash digests (`hashlib`, `crypto.createHash`, `bin2hex`), and type coercions (`+x`, `Number()`, `int()`, `filter_var`).
- **Custom Rule Definitions (`.llmscan.yml`)**:
  Extend the engine with project-specific `sources`, `sinks`, and `sanitizers` per language without modifying scanner code.
- **Cross-File & Intra-File Taint Analysis (`ProjectIndex`)**:
  Automatically indexes function summaries across files in your workspace to track untrusted inputs, LLM responses, sanitizers, and dangerous sink wrappers across module boundaries (`Source -> Cross-File Helper -> Sink`).
- **Interactive VS Code Extension, Dataflow Graph & Auto-Fix**:
  Includes a dedicated Activity Bar sidebar with severity badges, an interactive **Dataflow Taint Path Webview** (click any step node in the flowchart to jump to the exact line), real-time squiggly diagnostics, detailed hovers, one-click safe code refactoring QuickFixes (`shell=False`, `ast.literal_eval`, `yaml.safe_load`, `textContent`), reason-enforced suppressions, and AI fix prompt export.
- **CI/CD, Differential Scan & SARIF Integration**:
  Provides a standalone CLI supporting Git-based differential scans (`--changed-only` / `--diff-base <ref>`) and SARIF reports for native GitHub Code Scanning integration.
- **Baseline Support**:
  Create `.llmscan-baseline.json` to suppress existing technical debt and alert only on newly introduced security issues.

---

## 📁 Monorepo Structure

```
./
├── packages/core/     Analysis engine (Tree-sitter WASM + taint tracking). Independent of VS Code.
├── packages/cli/      CI CLI tool (outputs Text, JSON, and SARIF for GitHub Code Scanning).
├── packages/vscode/   VS Code Extension (Language Server Protocol + TreeView + Activity Bar).
└── scripts/           Build scripts and WASM distribution assets.
```

---

## 🚀 Quick Start

```bash
npm install          # Install dependencies (WASM grammar only, ignore-scripts=true)
npm test             # Run test suite across Core, CLI, and Language Server
npm run typecheck    # Strict TypeScript verification
npm run build        # Build packages/cli/dist and packages/vscode/dist
```

---

## 💻 VS Code Extension

Package and install the extension locally:

```bash
npm run package:extension
code --install-extension packages/vscode/llm-security-scan-1.6.0.vsix
```

See [packages/vscode/README.md](packages/vscode/README.md) for full extension documentation.

---

## 🛠️ CLI Usage (CI / GitHub Actions)

```bash
node packages/cli/dist/cli.js scan [paths...] [--format text|json|sarif] [--output file]
                                   [--changed-only | --diff-base <ref>]
                                   [--baseline file | --no-baseline | --update-baseline]
                                   [--min-confidence low|medium|high] [--fail-on low|medium|high|critical|none]
```

- **Exit Codes**: `0` Clean / `1` Vulnerabilities meeting or exceeding `failOn` found outside baseline / `2` Execution error
- **Differential Scan**: Use `--changed-only` (against `HEAD`) or `--diff-base origin/main` in pull request pipelines to scan only modified files.
- The `dist/` bundle includes all dependencies and WebAssembly grammars, requiring only Node.js 18+.

### GitHub Actions Workflow Example

```yaml
- run: npm ci && npm run build
- run: node packages/cli/dist/cli.js scan --diff-base origin/main --format sarif --output llmscan.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: llmscan.sarif
```

### AI Triage (Optional, v2.1.0)

Findings are sent to an AI only when `--triage` is given. Without it, the CLI makes no network requests.

```bash
export LLMSCAN_TRIAGE_API_KEY=...   # read only from the environment (not needed for Ollama)
node packages/cli/dist/cli.js scan --triage --triage-provider anthropic --triage-model <model-id> \
  [--triage-endpoint <url>] [--triage-min-severity high] [--triage-max-findings 20] [--triage-concurrency 4] \
  [--triage-cache .llmscan/triage-cache.json | --no-triage-cache] [--triage-ignore-false-positives]
```

- **`--triage-dry-run`** prints the masked payloads to stderr without sending anything. Use it to audit before adoption.
- **Selection**: by default, up to 20 findings of severity `high` or above, highest first. Payloads match the VS Code extension: a masked snippet bounded to the enclosing function plus the finding. File paths are never sent.
- **Output**: JSON adds `triage` to each finding; SARIF adds `properties.llmscanTriage`. Findings judged `false_positive` get a SARIF `suppressions` entry (`kind: external`, `status: underReview`), distinct from human-approved suppressions; the finding itself is kept.
- **Exit code**: AI verdicts do not affect the exit code unless `--triage-ignore-false-positives` is set, which excludes `false_positive` findings from the `--fail-on` check.
- **Cache**: verdicts are cached in `.llmscan/triage-cache.json`, keyed by the masked payload and model, so identical content is not resent. The cache contains reasoning text; add it to `.gitignore`.
- Failed requests are reported by count and error type only; scan results are still written.

```yaml
- run: node packages/cli/dist/cli.js scan --diff-base origin/main --format sarif --output llmscan.sarif --triage --triage-provider anthropic --triage-model <model-id>
  env:
    LLMSCAN_TRIAGE_API_KEY: ${{ secrets.LLMSCAN_TRIAGE_API_KEY }}
```

---

## 🛡️ Detection Rules

| Rule ID | Category | Default Severity | Description |
|---|---|---|---|
| `{PY,JS,PHP}-SQLI-001` | SQL Injection | High | Unsanitized input embedded in SQL query string or raw ORM call |
| `{PY,JS,PHP}-CMDI-001` | OS Command Injection | Critical | Command execution via shell (`exec`, `spawn`, `shell=True`) |
| `{PY,JS,PHP}-CODEI-001` | Code Injection | Critical | Dynamic code execution (`eval`, `new Function`, `setTimeout`) |
| `{PY,JS,PHP}-DESER-001` | Insecure Deserialization | High | Untrusted deserialization (`pickle`, `unserialize`, `yaml.load`) |
| `{PY,JS}-SSTI-001` | Template Injection | High | Dynamic template construction from external input |
| `{PY,JS,PHP}-XSS-001` | Cross-Site Scripting | Medium | Unescaped HTML rendering (`innerHTML`, `dangerouslySetInnerHTML`) |
| `PHP-FILEINC-001` | File Inclusion | High | Dynamic path used in `include` / `require` |
| `{PY,JS,PHP}-SSRF-001` | SSRF | High | Outbound HTTP request URL controlled by untrusted input |
| `{PY,JS,PHP}-PATH-001` | Path Traversal | High | File system read/write/delete path controlled by untrusted input |
| `LLM01-PROMPTI-001` | **OWASP LLM01** | High | Untrusted input concatenated into `system` / `developer` prompt |
| `LLM02-SECRET-001` | **OWASP LLM02** | High | Hardcoded LLM / Cloud API key or token in source code |
| `LLM05-*-001` | **OWASP LLM05** | Critical / High | LLM output flowing directly to dangerous sink |
| `LLM06-AGENCY-001` | **OWASP LLM06** | High | Agent tool (`@tool`, `tool({ execute })`, `DynamicTool`) runs shell / code / file writes without an approval step (v2.2.0) |
| `LLM07-SYSLEAK-001` | **OWASP LLM07** | High | Connection string, password or token embedded in a system prompt, including via string constants (v2.2.0 / v2.3.0) |
| `LLM08-VECTOR-001` | **OWASP LLM08** | Medium | Untrusted input indexed into a vector store or used as a RAG metadata filter (v2.2.0) |
| `LLM10-UNBOUNDED-001` | **OWASP LLM10** | Low | Direct LLM API call without an output token limit (`max_tokens`), or inside a retry loop with no attempt limit (v2.2.0 / v2.3.0) |
| `LLMSCAN-SUPPRESS-001` | Invalid Suppression | Low | Suppression comment without reason |

---

## 🔒 Privacy & Security

LLMScan parses code strictly on your local machine using Tree-sitter WebAssembly. **No code, file names, or telemetry data are ever uploaded or transmitted.**

---

## 📄 License

[Apache License 2.0](LICENSE)
