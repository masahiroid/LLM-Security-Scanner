import type { Node } from 'web-tree-sitter';
import {
  VECTOR_FILTER_KEY_REGEX,
  VECTOR_GENERIC_INGEST_METHOD_REGEX,
  VECTOR_GENERIC_SEARCH_METHOD_REGEX,
  VECTOR_INGEST_METHOD_REGEX,
  VECTOR_SEARCH_METHOD_REGEX,
  VECTOR_STORE_RECEIVER_REGEX,
} from '../constants';
import type { CallInfo } from '../languages/spec';
import { isObjectOrDictNode, iterateKeyValues } from './literal-utils';

/**
 * ベクトルストアへの投入・検索フィルタとして外部入力が届くと危険な引数を返す（OWASP LLM08 検査用）。
 * - 投入（add_texts / addDocuments / upsert 等）: すべての引数
 * - 検索（similarity_search 等）: メタデータフィルタ（filter / where 等）の値のみ
 */
export function extractVectorStoreTargets(call: CallInfo): Node[] {
  const storeLike = VECTOR_STORE_RECEIVER_REGEX.test(lastReceiverSegment(call.receiver));

  if (
    VECTOR_INGEST_METHOD_REGEX.test(call.name) ||
    (storeLike && VECTOR_GENERIC_INGEST_METHOD_REGEX.test(call.name))
  ) {
    return [...call.args, ...call.kwargs.values()];
  }

  if (
    VECTOR_SEARCH_METHOD_REGEX.test(call.name) ||
    (storeLike && VECTOR_GENERIC_SEARCH_METHOD_REGEX.test(call.name))
  ) {
    const targets: Node[] = [];
    for (const [k, v] of call.kwargs) if (VECTOR_FILTER_KEY_REGEX.test(k)) targets.push(v);
    for (const arg of call.args) {
      if (!isObjectOrDictNode(arg)) continue;
      for (const { keyText, valueNode } of iterateKeyValues(arg)) {
        if (VECTOR_FILTER_KEY_REGEX.test(keyText)) targets.push(valueNode);
      }
    }
    return targets;
  }
  return [];
}

function lastReceiverSegment(receiver: string): string {
  const cleaned = receiver.replace(/\(\)$/, '').replace(/^\$/, '');
  return cleaned.slice(cleaned.lastIndexOf('.') + 1);
}
