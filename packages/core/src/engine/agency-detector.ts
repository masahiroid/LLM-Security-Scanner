import type { Node } from 'web-tree-sitter';
import {
  AGENCY_APPROVAL_REGEX,
  AGENCY_DANGEROUS_CALL_REGEX,
  AGENCY_DANGEROUS_SINK_KINDS,
  TOOL_DECORATOR_REGEX,
  TOOL_DEFINITION_CALL_REGEX,
} from '../constants';
import type { CallInfo, SinkMatch } from '../languages/spec';
import { named } from './ast-utils';

/** エージェントのツールを定義する呼び出し（`tool({ execute })`、`new DynamicTool({ func })` 等）か */
export function isToolDefinitionCall(call: CallInfo): boolean {
  return TOOL_DEFINITION_CALL_REGEX.test(call.path);
}

/** Python の `@tool` / `@function_tool` で修飾された関数定義か */
export function isToolDecorated(decorated: Node): boolean {
  return named(decorated).some((d) => d.type === 'decorator' && TOOL_DECORATOR_REGEX.test(d.text));
}

/** ツール定義の中に人間の承認ステップ（needsApproval / interrupt / confirm 等）があるか */
export function hasApprovalStep(definition: Node): boolean {
  return AGENCY_APPROVAL_REGEX.test(definition.text);
}

/** ツール本体の中で、承認なしに実行すると危険な呼び出しか（OWASP LLM06 検査用） */
export function isDangerousToolAction(call: CallInfo, sink: SinkMatch | null): boolean {
  if (sink && AGENCY_DANGEROUS_SINK_KINDS.has(sink.kind)) return true;
  return AGENCY_DANGEROUS_CALL_REGEX.test(call.path);
}
