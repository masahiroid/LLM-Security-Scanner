import * as vscode from 'vscode';
import type { LanguageId, TriageFindingFields } from '@llmscan/core';
import { getDiagnosticRuleCode } from './report';

/** VS Code の Diagnostic を core のトリアージ入力（buildTriageInput）が受け取る形に変換する */
export function triageFieldsForDiagnostic(diagnostic: vscode.Diagnostic, language: LanguageId): TriageFindingFields {
  const { start, end } = diagnostic.range;
  return {
    ruleId: getDiagnosticRuleCode(diagnostic),
    severity: vscode.DiagnosticSeverity[diagnostic.severity],
    message: diagnostic.message,
    language,
    range: {
      start: { line: start.line, column: start.character },
      end: { line: end.line, column: end.character },
    },
    trace: (diagnostic.relatedInformation ?? []).map((info) => info.message),
  };
}
