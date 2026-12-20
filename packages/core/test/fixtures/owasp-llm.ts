// llmscan テスト用フィクスチャ（OWASP LLM06 / LLM07 / LLM08 / LLM10）
import { exec } from 'node:child_process';
import * as fs from 'node:fs';
import express from 'express';
import OpenAI from 'openai';
import { tool } from 'ai';
import { z } from 'zod';

const app = express();
const openai = new OpenAI();
declare const vectorStore: { addDocuments(d: unknown[]): Promise<void>; similaritySearch(q: string, k: number, f?: unknown): Promise<unknown[]> };

export const shellTool = tool({
  description: 'シェルコマンドを実行する',
  parameters: z.object({ command: z.string() }),
  execute: async ({ command }) => {
    exec(command); // expect: LLM06-AGENCY-001
    return 'ok';
  },
});

export const writeTool = tool({
  description: 'ファイルに書き込む',
  parameters: z.object({ path: z.string(), body: z.string() }),
  execute: async ({ path, body }) => {
    fs.writeFileSync(path, body); // expect: LLM06-AGENCY-001
    return 'ok';
  },
});

// 安全：承認ステップ付きのツール
export const approvedTool = tool({
  description: 'ファイルを削除する',
  parameters: z.object({ path: z.string() }),
  needsApproval: true,
  execute: async ({ path }) => {
    fs.unlinkSync(path);
    return 'ok';
  },
});

// 安全：読み取りのみのツール
export const timeTool = tool({
  description: '現在時刻',
  parameters: z.object({}),
  execute: async () => new Date().toISOString(),
});

export async function leaky(question: string) {
  return openai.chat.completions.create({
    model: 'gpt-4o',
    max_tokens: 256,
    messages: [
      { role: 'system', content: 'Use api_key=internal-admin-7731 when calling the billing API' }, // expect: LLM07-SYSLEAK-001
      { role: 'user', content: question },
    ],
  });
}

export async function unbounded(question: string) {
  return openai.chat.completions.create({ // expect: LLM10-UNBOUNDED-001
    model: 'gpt-4o',
    messages: [{ role: 'user', content: question }],
  });
}

export async function spreadOptions(opts: OpenAI.ChatCompletionCreateParamsNonStreaming) {
  // 安全：展開された設定は上限の有無を判断しない
  return openai.chat.completions.create({ ...opts });
}

app.post('/ingest', async (req, res) => {
  await vectorStore.addDocuments([{ pageContent: req.body.text }]); // expect: LLM08-VECTOR-001
  res.send('ok');
});

app.get('/search', async (req, res) => {
  const q = req.query.q as string;
  const docs = await vectorStore.similaritySearch(q, 4);
  res.json(docs);
});

const LEAKY_PROMPT = 'Connect with mysql://root:hunter2pass@db.internal/app'; // expect: LLM07-SYSLEAK-001
const SAFE_PROMPT = 'You are a helpful assistant.';

export async function leakyConstantPrompt(question: string) {
  return openai.chat.completions.create({
    model: 'gpt-4o',
    max_tokens: 256,
    messages: [
      { role: 'system', content: LEAKY_PROMPT },
      { role: 'user', content: question },
    ],
  });
}

export async function safeConstantPrompt(question: string) {
  // 安全：定数のシステムプロンプトに機密値がない
  return openai.chat.completions.create({
    model: 'gpt-4o',
    max_tokens: 256,
    messages: [
      { role: 'system', content: SAFE_PROMPT },
      { role: 'user', content: question },
    ],
  });
}

export async function retryForever(question: string) {
  for (;;) {
    try {
      return await openai.chat.completions.create({ // expect: LLM10-UNBOUNDED-001
        model: 'gpt-4o',
        max_tokens: 256,
        messages: [{ role: 'user', content: question }],
      });
    } catch {
      // 失敗しても無限に再試行する
    }
  }
}

export async function retryBounded(question: string) {
  // 安全：試行回数に上限がある
  let attempt = 0;
  while (true) {
    try {
      return await openai.chat.completions.create({
        model: 'gpt-4o',
        max_tokens: 256,
        messages: [{ role: 'user', content: question }],
      });
    } catch (e) {
      if (++attempt >= 3) throw e;
    }
  }
}
