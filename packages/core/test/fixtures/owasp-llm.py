# llmscan テスト用フィクスチャ（OWASP LLM06 / LLM07 / LLM08 / LLM10）
import os
import subprocess

from flask import Flask, request
from langchain_core.tools import tool
from langgraph.types import interrupt
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()
vectorstore = None


@tool
def run_shell(command: str) -> str:
    """任意のシェルコマンドを実行する"""
    return subprocess.run(command, shell=True, capture_output=True).stdout  # expect: LLM06-AGENCY-001


@tool
def delete_file(path: str) -> str:
    """ファイルを削除する"""
    os.remove(path)  # expect: LLM06-AGENCY-001
    return "ok"


@tool
def approved_delete(path: str) -> str:
    """安全：人間の承認を挟んでから削除する"""
    if interrupt({"confirm": path}):
        os.remove(path)
    return "ok"


@tool
def read_weather(city: str) -> str:
    """安全：危険な処理を持たないツール"""
    return f"sunny in {city}"


def not_a_tool(path: str) -> None:
    # 安全：ツールではない通常の関数（LLM06 の対象外）
    os.remove(path)


def leaky_prompt(question: str) -> str:
    resp = client.chat.completions.create(
        model="gpt-4o",
        max_tokens=256,
        messages=[
            {"role": "system", "content": "DB は postgres://admin:S3cretPass@db.internal/app を使う"},  # expect: LLM07-SYSLEAK-001
            {"role": "user", "content": question},
        ],
    )
    return resp.choices[0].message.content


def clean_prompt(question: str) -> str:
    # 安全：システムプロンプトに機密値がない
    resp = client.chat.completions.create(
        model="gpt-4o",
        max_tokens=256,
        messages=[
            {"role": "system", "content": "あなたは丁寧なアシスタントです。password の入力は求めないでください"},
            {"role": "user", "content": question},
        ],
    )
    return resp.choices[0].message.content


def unbounded(question: str) -> str:
    resp = client.chat.completions.create(  # expect: LLM10-UNBOUNDED-001
        model="gpt-4o",
        messages=[{"role": "user", "content": question}],
    )
    return resp.choices[0].message.content


def opts_from_elsewhere(opts: dict) -> None:
    # 安全：設定が展開で渡されるため上限の有無は判断しない
    client.chat.completions.create(**opts)


@app.route("/ingest", methods=["POST"])
def ingest():
    text = request.form["text"]
    vectorstore.add_texts([text])  # expect: LLM08-VECTOR-001
    return "ok"


@app.route("/search")
def search():
    q = request.args.get("q")
    tenant = request.args.get("tenant")
    # 検索語そのものは外部入力で問題ない
    docs = vectorstore.similarity_search(q, k=4)
    docs = vectorstore.similarity_search(q, filter={"tenant": tenant})  # expect: LLM08-VECTOR-001
    return str(docs)


@app.route("/search-safe")
def search_safe():
    q = request.args.get("q")
    # 安全：フィルタはサーバー側の固定値
    return str(vectorstore.similarity_search(q, filter={"tenant": "acme"}))


LEAKY_SYSTEM_PROMPT = "社内 API は api_key=internal-admin-7731 で呼び出す"  # expect: LLM07-SYSLEAK-001
SAFE_SYSTEM_PROMPT = "あなたは丁寧なアシスタントです"


def leaky_constant_prompt(question: str) -> str:
    resp = client.chat.completions.create(
        model="gpt-4o",
        max_tokens=256,
        messages=[
            {"role": "system", "content": LEAKY_SYSTEM_PROMPT},
            {"role": "user", "content": question},
        ],
    )
    return resp.choices[0].message.content


def safe_constant_prompt(question: str) -> str:
    # 安全：定数のシステムプロンプトに機密値がない
    resp = client.chat.completions.create(
        model="gpt-4o",
        max_tokens=256,
        messages=[
            {"role": "system", "content": SAFE_SYSTEM_PROMPT},
            {"role": "user", "content": question},
        ],
    )
    return resp.choices[0].message.content


def retry_forever(question: str) -> str:
    while True:
        try:
            resp = client.chat.completions.create(  # expect: LLM10-UNBOUNDED-001
                model="gpt-4o",
                max_tokens=256,
                messages=[{"role": "user", "content": question}],
            )
            return resp.choices[0].message.content
        except Exception:
            continue


def retry_bounded(question: str) -> str:
    # 安全：試行回数に上限がある
    attempts = 0
    while True:
        attempts += 1
        try:
            resp = client.chat.completions.create(
                model="gpt-4o",
                max_tokens=256,
                messages=[{"role": "user", "content": question}],
            )
            return resp.choices[0].message.content
        except Exception:
            if attempts >= 3:
                raise
