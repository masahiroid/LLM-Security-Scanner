import { type Finding, owaspForRuleId } from '@llmscan/core';

/** 汚染の追跡を伴わない（構文パターンで検出する）指摘の英語の要約 */
const STATIC_SUMMARY_EN: Partial<Record<Finding['kind'], string>> = {
  secret: 'Hardcoded API key or secret detected in source code.',
  agency: 'Agent tool performs a dangerous action without a human approval step.',
  syspromptleak: 'System prompt contains a credential such as a connection string or password.',
  unbounded: 'LLM call does not set an output token limit (max_tokens).',
};

/** OWASP LLM Top 10 のルールなら「LLM0x 項目名 / 」を返す（それ以外は空文字） */
export function owaspLlmPrefix(ruleId: string, isJa: boolean): string {
  if (!ruleId.startsWith('LLM')) return '';
  const owasp = owaspForRuleId(ruleId);
  return `${owasp.id.split(':')[0]} ${isJa ? owasp.title : owasp.titleEn} / `;
}

/** 英語表示用の指摘の要約（汚染経路のある指摘は出どころを示す） */
export function englishSummary(f: Finding): string {
  const fixed = STATIC_SUMMARY_EN[f.kind];
  if (fixed) return fixed;
  const originLabel =
    f.origin === 'llm' ? 'LLM output' : f.origin === 'user' ? 'Untrusted user input' : 'Function parameter';
  return `${originLabel} flows into a dangerous sink without sanitization.`;
}
