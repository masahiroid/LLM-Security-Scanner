import { triageContextBounds } from './triage-context';
import type { Finding, LanguageId, Range, TriageRequestInput } from './types';

/** トリアージ入力の組み立てに必要な指摘の最小情報（VS Code の Diagnostic からも作れる形） */
export interface TriageFindingFields {
  ruleId: string;
  severity: string;
  message: string;
  language: LanguageId;
  /** 0-based の範囲 */
  range: Range;
  trace: string[];
}

/** 指摘の最小情報から AI トリアージ入力を組み立てる（ファイルパスは含めない） */
export async function buildTriageInput(fields: TriageFindingFields, sourceText: string, isJa = true): Promise<TriageRequestInput> {
  const { start, end } = fields.range;
  const bounds = await triageContextBounds(sourceText, fields.language, start.line, start.column);
  return {
    ruleId: fields.ruleId,
    severity: fields.severity,
    message: fields.message,
    filePath: '',
    language: fields.language,
    startLine: start.line + 1,
    endLine: end.line + 1,
    trace: fields.trace,
    sourceText,
    isJa,
    ...bounds,
  };
}

/** 静的解析の指摘から AI トリアージ入力を組み立てる（ファイルパスは含めない） */
export function triageInputForFinding(finding: Finding, sourceText: string, isJa = true): Promise<TriageRequestInput> {
  return buildTriageInput({ ...finding, trace: finding.trace.map((step) => step.message) }, sourceText, isJa);
}
