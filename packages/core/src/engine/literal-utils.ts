import type { Node } from 'web-tree-sitter';
import { named } from './ast-utils';

/** オブジェクト / 辞書 / 連想配列リテラルの判定とキー・値の列挙（言語共通） */

export function isObjectOrDictNode(node: Node): boolean {
  return (
    node.type === 'dictionary' ||
    node.type === 'object' ||
    node.type === 'array_creation_expression'
  );
}

export function isListOrArrayNode(node: Node): boolean {
  return (
    node.type === 'list' ||
    node.type === 'array' ||
    node.type === 'array_creation_expression'
  );
}

export function iterateKeyValues(node: Node): { keyText: string; valueNode: Node }[] {
  const entries: { keyText: string; valueNode: Node }[] = [];
  for (const child of named(node)) {
    if (child.type === 'pair') {
      const k = child.childForFieldName('key');
      const v = child.childForFieldName('value');
      if (k && v) entries.push({ keyText: k.text.trim(), valueNode: v });
    } else if (child.type === 'array_element_initializer') {
      const parts = named(child);
      if (parts.length === 2) {
        entries.push({ keyText: parts[0].text.trim(), valueNode: parts[1] });
      }
    }
  }
  return entries;
}
