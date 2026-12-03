import type { Node } from 'web-tree-sitter';
import { MAX_TOKENS_KEY_REGEX, UNBOUNDED_LLM_CALL_REGEX } from '../constants';
import type { CallInfo } from '../languages/spec';
import { named } from './ast-utils';
import { isObjectOrDictNode, iterateKeyValues } from './literal-utils';

const SPREAD_TYPES = new Set(['spread_element', 'dictionary_splat', 'variadic_unpacking']);

/**
 * LLM API の直接呼び出しで出力トークン上限が指定されていないか（OWASP LLM10 検査用）。
 * 引数がリテラルで書かれ、上限キーが無いと確定できる場合だけ true を返す
 * （変数や展開で渡された設定は中身が分からないため報告しない）。
 */
export function lacksOutputTokenLimit(call: CallInfo): boolean {
  if (!UNBOUNDED_LLM_CALL_REGEX.test(call.path)) return false;
  if ([...call.kwargs.keys()].some((k) => MAX_TOKENS_KEY_REGEX.test(k))) return false;

  let sawLiteralOptions = call.kwargs.size > 0;
  for (const arg of call.args) {
    if (!isObjectOrDictNode(arg)) return false;
    if (named(arg).some((c) => SPREAD_TYPES.has(c.type))) return false;
    if (hasLimitKey(arg)) return false;
    sawLiteralOptions = true;
  }
  return sawLiteralOptions && !hasSplatArgument(call.node);
}

function hasLimitKey(obj: Node): boolean {
  return iterateKeyValues(obj).some(({ keyText }) => MAX_TOKENS_KEY_REGEX.test(keyText));
}

/** Python の `**kwargs` / `*args` は callInfo で位置引数に畳まれるため、元の引数リストで確認する */
function hasSplatArgument(callNode: Node): boolean {
  const argsNode = callNode.childForFieldName('arguments');
  if (!argsNode) return false;
  return named(argsNode).some(
    (a) => a.type === 'dictionary_splat' || a.type === 'list_splat' || a.type === 'spread_element',
  );
}
