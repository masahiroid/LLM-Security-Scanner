import type { Node } from 'web-tree-sitter';
import {
  INFINITE_FOR_HEADER_REGEX,
  INFINITE_LOOP_CONDITION_REGEX,
  LOOP_BOUND_COMPARISON_OPERATORS,
  LOOP_COUNTER_UPDATE_OPERATORS,
  LOOP_STATEMENT_TYPES,
} from '../constants';
import { named } from './ast-utils';

const COUNTER_NAME_TYPES = new Set(['identifier', 'variable_name']);
const AUGMENTED_TYPES = new Set(['augmented_assignment', 'augmented_assignment_expression']);
const COMPARISON_TYPES = new Set(['comparison_operator', 'binary_expression']);

/**
 * 試行回数の上限がない無限ループか（OWASP LLM10 のループ内再試行検査用）。
 * 条件が常に真（`while True` / `while (true)` / `for (;;)`）で、
 * ループ内で増減するカウンタを比較していない場合だけ true を返す。
 */
export function isUnboundedLoop(node: Node): boolean {
  if (!LOOP_STATEMENT_TYPES.has(node.type) || !hasConstantTrueCondition(node)) return false;
  const counters = collectCounters(node);
  if (counters.size === 0) return true;
  return !descendants(node).some(
    (n) => isComparison(n) && descendants(n).some((d) => COUNTER_NAME_TYPES.has(d.type) && counters.has(d.text)),
  );
}

function hasConstantTrueCondition(node: Node): boolean {
  if (node.type === 'for_statement') return INFINITE_FOR_HEADER_REGEX.test(node.text);
  const condition = node.childForFieldName('condition');
  return !!condition && INFINITE_LOOP_CONDITION_REGEX.test(condition.text.trim());
}

/** `n += 1` / `n++` / `n = n + 1` で増減する変数名 */
function collectCounters(loop: Node): Set<string> {
  const names = new Set<string>();
  for (const n of descendants(loop)) {
    if (AUGMENTED_TYPES.has(n.type)) {
      const op = n.childForFieldName('operator')?.text ?? '';
      const left = n.childForFieldName('left');
      if (left && COUNTER_NAME_TYPES.has(left.type) && LOOP_COUNTER_UPDATE_OPERATORS.has(op)) names.add(left.text);
    } else if (n.type === 'update_expression') {
      const arg = n.childForFieldName('argument') ?? named(n)[0];
      if (arg && COUNTER_NAME_TYPES.has(arg.type)) names.add(arg.text);
    } else if (n.type === 'assignment' || n.type === 'assignment_expression') {
      const left = n.childForFieldName('left');
      const right = n.childForFieldName('right');
      if (left && right && COUNTER_NAME_TYPES.has(left.type) && isSelfIncrement(left.text, right)) names.add(left.text);
    }
  }
  return names;
}

function isSelfIncrement(name: string, right: Node): boolean {
  const op = right.childForFieldName('operator')?.text;
  return (
    (right.type === 'binary_operator' || right.type === 'binary_expression') &&
    (op === '+' || op === '-') &&
    named(right).some((c) => c.text === name)
  );
}

function isComparison(n: Node): boolean {
  if (!COMPARISON_TYPES.has(n.type)) return false;
  if (n.type === 'comparison_operator') return true;
  return LOOP_BOUND_COMPARISON_OPERATORS.has(n.childForFieldName('operator')?.text ?? '');
}

function descendants(node: Node): Node[] {
  const out: Node[] = [];
  const stack = [...named(node)];
  while (stack.length > 0) {
    const n = stack.pop()!;
    out.push(n);
    stack.push(...named(n));
  }
  return out;
}
