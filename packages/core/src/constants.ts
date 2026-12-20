import type { Confidence, OriginKind, Severity, TriageProvider } from './types';

/**
 * コアエンジンおよびスキャナー全体で利用する定数定義
 * マジックナンバーおよびハードコードを排除し、設定可能な値を一元管理する
 */

/** スキャナーのパッケージバージョン */
export const LLMSCAN_VERSION = '2.3.0';

/** トレース経路に記録する最大ステップ数 */
export const MAX_TRACE_STEPS = 12;

/** ログやホバー等で表示するコード片の最大文字数 */
export const MAX_DISPLAY_TEXT_LENGTH = 60;

/** コード片を省略表記する際のプレフィックス文字数 */
export const TEXT_TRUNCATION_LIMIT = 57;

/** ワークスペーススキャン時にスキップする巨大ファイルの上限バイト数 (2MB) */
export const MAX_FILE_SIZE_BYTES = 2_000_000;

/** エディタ入力時のデバウンス待ち時間 (ミリ秒) */
export const DEFAULT_DEBOUNCE_MS = 300;

/** 指紋（フィンガープリント）生成時のハッシュ文字数 */
export const FINGERPRINT_HASH_LENGTH = 32;

/** 汚染源（Origin）の優先順位（数値が大きい方を優先して採用） */
export const ORIGIN_PRIORITY: Record<OriginKind, number> = {
  param: 0,
  user: 1,
  llm: 2,
};

/** 重大度（Severity）の順序スコア */
export const SEVERITY_ORDER: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

/** 確信度（Confidence）の順序スコア */
export const CONFIDENCE_ORDER: Record<Confidence, number> = {
  low: 0,
  medium: 1,
  high: 2,
};

/** 確信度の日本語表示ラベル */
export const CONFIDENCE_LABEL: Record<Confidence, string> = {
  high: '高',
  medium: '中',
  low: '低',
};

/** 確信度の英語表示ラベル */
export const CONFIDENCE_LABEL_EN: Record<Confidence, string> = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

/** 抑制ルールの識別ID */
export const SUPPRESSION_RULE_ID = 'LLMSCAN-SUPPRESS-001';

/** 許可リスト検証関数・メソッドの照合正規表現 */
export const ALLOWLIST_CALL_PATTERN = /^(in_array|array_key_exists|isset)\s*\(|\.(includes|has|hasOwnProperty)\s*\(/;

/** 抑制コメントの検出正規表現 */
export const SUPPRESSION_COMMENT_PATTERN = /llmscan-ignore(?:\[([^\]]*)\])?(?:\s*:\s*(.*))?/;

/** LLM ツール呼び出し・関数引数アクセスのプロパティパス（JS/TS, Python） */
export const LLM_TOOL_PATH_PATTERN =
  /(^|\.)(?:tool_?calls?(\[\])?\.(?:function\.(?:arguments|parsed_arguments)|args|arguments)|tool_?calls?|tool_?input|action\.tool_?input)\b/i;

/** MCP (Model Context Protocol) ツールハンドラーの引数プロパティパス */
export const MCP_TOOL_PARAM_PATTERN =
  /(^|\.)(?:request\.params\.arguments|params\.arguments|callTool\.arguments)\b/i;

/** 単項演算子で結果が非汚染（真偽値・数値等）となる演算子セット */
export const CLEAN_UNARY_OPERATORS = new Set(['!', 'not', '+', '-', '~', 'typeof', 'void', 'delete']);

// --- JavaScript / TypeScript 無害化パターン ---
export const JS_SAFE_PRIMITIVES_REGEX =
  /^(Number|parseInt|parseFloat|BigInt|Boolean|isNaN|Number\.parseInt|Number\.parseFloat|Math\.\w+|crypto\.randomUUID)$/;

export const JS_VALIDATOR_SAFE_REGEX =
  /^validator\.(isNumeric|isInt|isFloat|isUUID|isAlphanumeric|isIP|isPort|isHexadecimal|isMD5|isISO8601|isJWT|isPostalCode|isMACAddress|isBoolean|isDataURI)$/;

export const JS_ZOD_SAFE_SCHEMA_REGEX =
  /^z\.(coerce\.)?(number|boolean|bigint|date)\.(parse|safeParse)$/;

export const JS_ZOD_SAFE_STRING_SCHEMA_REGEX =
  /^z\.(enum|literal)\.(parse|safeParse)$|^z\.string\.(uuid|ip|datetime|regex)\.(parse|safeParse)$/;

export const JS_YUP_SAFE_SCHEMA_REGEX =
  /^yup\.(number|boolean|date)\.(validate|validateSync|cast)$/;

export const JS_CRYPTO_HASH_REGEX =
  /(^|\.)createHash(\.\w+)*\.digest$|^(crypto\.)?(subtle\.digest|randomUUID|randomInt|randomBytes)$/;

// --- Python 無害化パターン ---
export const PY_SAFE_PRIMITIVES_REGEX =
  /^(int|float|bool|len|abs|round|uuid\.UUID|UUID|ord|hash|id|isinstance|callable)$/;

export const PY_SAFE_MATH_REGEX =
  /^math\.(floor|ceil|sqrt|trunc|abs|sin|cos|tan|log|exp|pow|factorial)$/;

export const PY_SAFE_IP_REGEX =
  /^ipaddress\.(ip_address|IPv4Address|IPv6Address|ip_network)$/;

export const PY_SAFE_DATETIME_REGEX =
  /^datetime\.(date|datetime|time)\.(fromisoformat|strptime)$/;

export const PY_SAFE_CRYPTO_REGEX =
  /^(hashlib\.\w+(\.\w+)*\.hexdigest|hmac\.\w+(\.\w+)*\.hexdigest|binascii\.(hexlify|b2a_hex|crc32)|zlib\.crc32|secrets\.(choice|randbelow|token_hex|token_urlsafe)|random\.(choice|randint|randrange|random))$/;

export const PY_SAFE_SCHEMA_REGEX =
  /^(TypeAdapter|pydantic\.TypeAdapter)\.validate_python$|^(pydantic\.)?(conint|PositiveInt|NonNegativeInt)$/;

// --- PHP 無害化パターン ---
export const PHP_SAFE_PRIMITIVES_REGEX =
  /^(intval|floatval|boolval|abs|count|ctype_digit|ctype_alnum|ctype_xdigit|is_numeric|strlen|uniqid|bin2hex|crc32|hexdec|random_int|random_bytes|md5|sha1|hash|hash_hmac)$/;

export const PHP_SAFE_FILTER_REGEX =
  /VALIDATE_(INT|FLOAT|BOOL|BOOLEAN|IP|MAC|DOMAIN)/;

// --- SSRF & パストラバーサル検出パターン (v1.5.0) ---
export const PY_SSRF_SINK_REGEX =
  /^(requests|httpx|aiohttp\.ClientSession)\.(get|post|put|delete|patch|head|options|request)$|^urllib\.request\.urlopen$/;

export const PY_PATH_SINK_REGEX =
  /^(builtins\.)?open$|^os\.(remove|unlink|rmdir|makedirs|listdir)$|^shutil\.(rmtree|copy|copy2|copyfile|move)$|^(flask\.)?send_file$/;

export const JS_SSRF_SINK_REGEX =
  /^(window\.|globalThis\.)?fetch$|^(axios|got|ky)\.(get|post|put|delete|patch|head|request)$|^axios$/;

export const JS_PATH_SINK_REGEX =
  /^(fs|fs\.promises| fsPromises)\.(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|createReadStream|createWriteStream)$|^(res|response)\.(sendFile|download)$/;

export const PHP_SSRF_SINK_REGEX = /^(curl_init|get_headers)$/;
export const PHP_PATH_SINK_REGEX =
  /^(file_get_contents|file_put_contents|fopen|readfile|unlink|rmdir|copy|rename)$/;

// --- OWASP LLM01: システムプロンプト汚染検出パターン ---
export const SYSTEM_ROLE_VALUE_REGEX = /^['"`]?(system|developer)['"`]?$/i;
export const SYSTEM_PROMPT_KEY_REGEX = /^['"`]?(system|system_instruction|systemInstruction|instructions)['"`]?$/;
export const SYSTEM_MESSAGE_CALL_REGEX = /(^|\.)(SystemMessage|ChatPromptTemplate\.from_messages)$/;
export const MESSAGES_KEY_REGEX = /^['"`]?messages['"`]?$/;
export const ROLE_KEY_REGEX = /^['"`]?role['"`]?$/;
export const CONTENT_KEY_REGEX = /^['"`]?(content|text)['"`]?$/;

// --- OWASP LLM02: ハードコードされた API キー・シークレット検出パターン ---
export const HARDCODED_API_KEY_REGEX =
  /\b(sk-(?:proj-|ant-api03-|live-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|hf_[A-Za-z0-9]{30,}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{20,})\b/;

/** シークレット検出時にマスク表示する先頭文字数 */
export const MASKED_SECRET_PREFIX_LENGTH = 8;

// --- OWASP LLM06: 過剰な権限付与（エージェントツール定義） ---
/** エージェントのツールを定義する呼び出し（引数内の関数をツール本体として扱う） */
export const TOOL_DEFINITION_CALL_REGEX =
  /(^|\.)(tool|DynamicTool|DynamicStructuredTool|StructuredTool\.from_function|Tool\.from_function|FunctionTool\.from_defaults|createTool)$/;
/** ツール本体を示すデコレータ（Python） */
export const TOOL_DECORATOR_REGEX = /^@\s*([\w.]+\.)?(tool|function_tool)\b/;
/** ツール内で危険とみなす処理の種類（シンク種別） */
export const AGENCY_DANGEROUS_SINK_KINDS: ReadonlySet<string> = new Set(['cmdi', 'codei']);
/** ツール内で危険とみなすファイル書き込み・削除・外部送信 */
export const AGENCY_DANGEROUS_CALL_REGEX =
  /^(subprocess\.(run|call|Popen|check_call|check_output)|os\.(system|popen|remove|unlink|rmdir)|shutil\.(rmtree|move)|(fs|fs\.promises|fsPromises)\.(writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync)|(child_process\.)?(spawn|spawnSync|execFile|execFileSync)|file_put_contents|unlink|shell_exec|passthru|proc_open|system)$|\.(write_text|write_bytes)$/;
/** 承認ステップがあるとみなす呼び出し・キー */
export const AGENCY_APPROVAL_REGEX =
  /\b(needsApproval|requireApproval|require_approval|requires_approval|human_approval|humanApproval|interrupt|confirm|approve|ask_user|askUser|input)\s*[:=(]/;

// --- OWASP LLM07: システムプロンプト漏えい ---
/** システムプロンプト内の機密値（API キー・接続文字列・パスワード） */
export const SYSTEM_PROMPT_SECRET_REGEX =
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^\s:/@'"`]+:[^\s@'"`]+@|\b(?:password|passwd|pwd|api[_-]?key|secret|token)\s*[:=]\s*['"]?[^\s'"`{}$]{6,}/i;

// --- OWASP LLM08: ベクトル / 埋め込みの弱点 ---
/** RAG インデックスへの投入メソッド（メソッド名のみで判定できるもの） */
export const VECTOR_INGEST_METHOD_REGEX =
  /^(add_texts|aadd_texts|add_documents|aadd_documents|from_texts|afrom_texts|from_documents|afrom_documents|addDocuments|addVectors|fromTexts|fromDocuments)$/;
/** 汎用名のため、レシーバがベクトルストアらしい場合のみ投入とみなすメソッド */
export const VECTOR_GENERIC_INGEST_METHOD_REGEX = /^(upsert|add|insert)$/;
export const VECTOR_STORE_RECEIVER_REGEX =
  /(vector|vectorstore|vector_store|vectorStore|store|index|collection|pinecone|chroma|qdrant|weaviate|milvus|faiss|pgvector|lancedb)$/i;
/** 検索メソッド（メタデータフィルタの引数のみ検査する） */
export const VECTOR_SEARCH_METHOD_REGEX =
  /^(a?similarity_search\w*|max_marginal_relevance_search|similaritySearch\w*|maxMarginalRelevanceSearch|as_retriever|asRetriever)$/;
/** 汎用名のため、レシーバがベクトルストアらしい場合のみ検索とみなすメソッド */
export const VECTOR_GENERIC_SEARCH_METHOD_REGEX = /^(query|search)$/;
export const VECTOR_FILTER_KEY_REGEX = /^['"`]?(filter|where|where_document|metadata_filter|search_kwargs)['"`]?$/;

// --- OWASP LLM10: 無制限な消費 ---
/** 出力トークン上限を指定すべき LLM API の直接呼び出し */
export const UNBOUNDED_LLM_CALL_REGEX =
  /(^|\.)(chat\.completions\.create|completions\.create|responses\.create|generate_content|generateContent)$/;
/** 出力トークン上限の指定キー */
export const MAX_TOKENS_KEY_REGEX =
  /^['"`]?(max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens|max_new_tokens|generation_config|generationConfig|config)['"`]?$/;

/** 無限ループになり得るループ文の AST ノード種別 */
export const LOOP_STATEMENT_TYPES: ReadonlySet<string> = new Set(['while_statement', 'do_statement', 'for_statement']);
/** 常に真となるループ条件（`while True:` / `while (true)` / `while (1)`） */
export const INFINITE_LOOP_CONDITION_REGEX = /^\(?\s*(true|1)\s*\)?$/i;
/** 条件を省略した for 文（`for (;;)`） */
export const INFINITE_FOR_HEADER_REGEX = /^for\s*\([^;]*;\s*;/;
/** 試行回数カウンタとの比較とみなす演算子 */
export const LOOP_BOUND_COMPARISON_OPERATORS: ReadonlySet<string> = new Set(['<', '<=', '>', '>=', '==', '===', '!=', '!==']);
/** カウンタの増減とみなす複合代入演算子 */
export const LOOP_COUNTER_UPDATE_OPERATORS: ReadonlySet<string> = new Set(['+=', '-=']);

// --- OWASP LLM07: 定数経由のシステムプロンプト ---
/** 変数に代入された文字列リテラルとして追跡する AST ノード種別 */
export const STRING_LITERAL_TYPES: ReadonlySet<string> = new Set([
  'string',
  'concatenated_string',
  'template_string',
  'encapsed_string',
  'heredoc',
]);

/** クロスファイル関数要約でレシーバ付き呼び出し（obj.method）から除外する汎用メソッド名 */
export const AMBIGUOUS_SUMMARY_NAMES = new Set([
  'get',
  'set',
  'post',
  'put',
  'delete',
  'patch',
  'run',
  'exec',
  'execute',
  'query',
  'open',
  'close',
  'read',
  'write',
  'send',
  'render',
  'parse',
  'load',
  'loads',
  'dump',
  'dumps',
  'format',
  'create',
  'invoke',
  'call',
  'apply',
  'bind',
  'toString',
  'valueOf',
]);

// --- Phase 4 (v2.0.0): LLM ハイブリッド・トリアージ定数 ---

/** AI トリアージで対象行の前後何行をコード文脈として抽出するか */
export const TRIAGE_CONTEXT_RADIUS_LINES = 8;

/** AI トリアージ API リクエストの既定タイムアウト (ミリ秒) */
export const TRIAGE_REQUEST_TIMEOUT_MS = 30_000;

/** AI トリアージ応答の最大トークン数 */
export const TRIAGE_MAX_TOKENS = 1024;

/** Anthropic Messages API のバージョンヘッダ値 */
export const ANTHROPIC_API_VERSION = '2023-06-01';

/** プロバイダ別の既定 API エンドポイント */
export const DEFAULT_TRIAGE_ENDPOINTS: Record<TriageProvider, string> = {
  openai: 'https://api.openai.com/v1/chat/completions',
  anthropic: 'https://api.anthropic.com/v1/messages',
  ollama: 'http://127.0.0.1:11434/api/chat',
};

/** プロバイダ別の既定モデル名 */
export const DEFAULT_TRIAGE_MODELS: Record<TriageProvider, string> = {
  openai: 'gpt-4o-mini',
  anthropic: 'claude-haiku-5-5',
  ollama: 'qwen2.5-coder:7b',
};

/** サポートされる AI トリアージプロバイダ一覧 */
export const SUPPORTED_TRIAGE_PROVIDERS: readonly TriageProvider[] = ['openai', 'anthropic', 'ollama'] as const;

/** AI へ送信するプロンプトの最大文字数 */
export const TRIAGE_MAX_INPUT_CHARS = 24_000;
/** 受信する AI 応答の最大文字数 */
export const TRIAGE_MAX_RESPONSE_CHARS = 64_000;
/** 判定の再現性を優先した温度 */
export const TRIAGE_TEMPERATURE = 0.1;
export const TRIAGE_JSON_FENCE_PATTERN = /```(?:json)?\s*([\s\S]*?)```/i;
/** 送信前にマスクする機密情報パターン（ベストエフォート） */
export const TRIAGE_SECRET_PATTERNS = [
  /\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[\w-]{35}|hf_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
  /((?:api[_-]?key|secret|password|passwd|access[_-]?token|authorization)\s*[:=]\s*)(["'`])[^"'`\r\n]+\2/gi,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi,
];
export const TRIAGE_REDACTED = '[REDACTED]';

// --- Phase 5 (v2.1.0): CLI / CI 向け一括トリアージ定数 ---

/** 一括トリアージの既定同時送信数 */
export const TRIAGE_DEFAULT_CONCURRENCY = 4;
/** 同時送信数の上限 */
export const TRIAGE_MAX_CONCURRENCY = 16;
/** 1 回の実行で AI に送る指摘数の既定上限（コスト上限） */
export const TRIAGE_DEFAULT_MAX_FINDINGS = 20;
/** 1 回の実行で AI に送るプロンプト合計文字数の上限 */
export const TRIAGE_MAX_TOTAL_INPUT_CHARS = 400_000;
/** CLI が API キーを読む環境変数名 */
export const TRIAGE_API_KEY_ENV = 'LLMSCAN_TRIAGE_API_KEY';
/** 判定キャッシュの既定パス（ルートからの相対） */
export const DEFAULT_TRIAGE_CACHE_FILE = '.llmscan/triage-cache.json';
/** 判定キャッシュのファイル形式バージョン */
export const TRIAGE_CACHE_FORMAT_VERSION = 1;
/** キャッシュに保存する判定理由の最大文字数 */
export const TRIAGE_CACHE_MAX_REASONING_CHARS = 2_000;
/** SARIF の properties に格納するトリアージ結果のキー */
export const SARIF_TRIAGE_PROPERTY = 'llmscanTriage';
