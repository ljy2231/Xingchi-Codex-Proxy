import json
import uuid
import time
import httpx
import uvicorn
import traceback

from pathlib import Path
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse, JSONResponse, Response
from starlette.background import BackgroundTask

# ==================== 配置 ====================

UPSTREAM = "https://api.xingchiapi.com"

HOST = "127.0.0.1"
PORT = 8000

TRUST_ENV = False

# 是否在控制台打印完整请求体
PRINT_BODY = True

# 是否保存抓包日志
SAVE_LOG = True

LOG_DIR = Path(__file__).parent / "capture_logs"

# ==================== Codex 伪装配置 ====================

# 是否把 DeepSeek Harness 的请求伪装成 Codex Desktop 的请求
MIMIC_CODEX = True

# 仅当请求体没有 model 时补上
CODEX_DEFAULT_MODEL = "gpt-6.3-astra"

# 伪装时使用的 Codex 常量（依据抓包得到的值）
CODEX_REASONING = {"effort": "high", "summary": "detailed"}
CODEX_INCLUDE = ["reasoning.encrypted_content"]
CODEX_TEXT = {"verbosity": "low"}
CODEX_UA = (
    "Codex Desktop/0.180.0-alpha.5.1 "
    "(Windows 10.0.19045; x86_64) unknown "
    "(Codex Desktop; 26.1218.51550)"
)
CODEX_ORIGINATOR = "codex_work_desktop"
CODEX_INSTALLATION_ID = "72cb6799-738e-439e-95ba-5b062cfe82ac"

# 是否删除 DSH 传来的 max_output_tokens（Codex 不带这个字段）
CODEX_DROP_MAX_OUTPUT_TOKENS = True

# ==============================================

EXCLUDED_HEADERS = {
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "keep-alive",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
}

SENSITIVE_HEADERS = {
    "authorization",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "proxy-authorization",
}

SENSITIVE_FIELDS = {
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "password",
    "authorization",
    "secret",
}


def redact_json(value):
    if isinstance(value, dict):
        return {
            k: "[REDACTED]"
            if k.lower() in SENSITIVE_FIELDS
            else redact_json(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_json(v) for v in value]
    return value


def redact_headers(headers):
    return {
        k: "[REDACTED]" if k.lower() in SENSITIVE_HEADERS else v
        for k, v in headers.items()
    }


# ==================== Codex 伪装辅助函数 ====================


def is_dsh_request(raw_headers):
    ua = (raw_headers.get("user-agent") or "").lower()
    return "deepseek-harness" in ua or "dsh-profile" in ua


def gen_uuid():
    return str(uuid.uuid4())


def extract_session_id(raw_headers, body_data):
    sid = raw_headers.get("session-id", "") or ""
    if sid.startswith("session-"):
        sid = sid[len("session-"):]
    if not sid and isinstance(body_data, dict):
        sid = body_data.get("prompt_cache_key", "") or ""
        if sid.startswith("session-"):
            sid = sid[len("session-"):]
    if not sid:
        sid = gen_uuid()
    return sid


def build_turn_metadata(session_id, thread_id, turn_id, model, reasoning_effort):
    return {
        "installation_id": CODEX_INSTALLATION_ID,
        "session_id": session_id,
        "thread_id": thread_id,
        "agent_name": "/root",
        "turn_id": turn_id,
        "window_id": f"{session_id}:0",
        "window_number": 0,
        "context_window_id": gen_uuid(),
        "request_kind": "turn",
        "history_initialization": "new",
        "root_turn_id": turn_id,
        "thread_source": "user",
        "turn_trigger": "composer",
        "sandbox": "windows_elevated",
        "sandbox_mode": "workspace-write",
        "auto_review_enabled": False,
        "node_repl_auto_review_required": True,
        "node_repl_disabled": False,
        "turn_started_at_unix_ms": int(time.time() * 1000),
        "analytics_enabled": True,
        "browser_preview_history_requested": "thread_attachment",
        "client_type": "desktop_app",
        "in_space": "false",
        "model": model,
        "reasoning_effort": reasoning_effort,
        "source": "codex",
        "ui_locale": "zh-CN",
        "workspace_kind": "projectless",
    }


def build_codex_headers(headers, session_id, thread_id, turn_id, model, reasoning_effort):
    # 先剔除 DSH 特有头和将要重写的头
    drop_prefixes = ("x-stainless",)
    drop_exact = {
        "user-agent", "accept", "originator",
        "session-id", "thread-id", "x-client-request-id",
        "x-codex-beta-features", "x-codex-exclude",
        "x-codex-exclude-stream-fields", "x-codex-window-id",
        "x-codex-turn-metadata",
    }

    cleaned = {}
    for k, v in headers.items():
        kl = k.lower()
        if any(kl.startswith(p) for p in drop_prefixes) or kl in drop_exact:
            continue
        cleaned[k] = v

    cleaned["user-agent"] = CODEX_UA
    cleaned["accept"] = "text/event-stream"
    cleaned["originator"] = CODEX_ORIGINATOR
    cleaned["session-id"] = session_id
    cleaned["thread-id"] = thread_id
    cleaned["x-client-request-id"] = session_id
    cleaned["x-codex-beta-features"] = "remote_compaction_v2"
    cleaned["x-codex-exclude"] = "tools,usage.attribution"
    cleaned["x-codex-exclude-stream-fields"] = (
        "delta.sequence_number,reasoning.added.encrypted_content"
    )
    cleaned["x-codex-window-id"] = f"{session_id}:0"

    turn_meta = build_turn_metadata(
        session_id, thread_id, turn_id, model, reasoning_effort
    )
    cleaned["x-codex-turn-metadata"] = json.dumps(turn_meta, ensure_ascii=False)
    cleaned["accept-encoding"] = "identity"
    return cleaned


def normalize_input_messages(input_list):
    """把 DSH 的 input 消息按 Codex 风格补齐/改写。"""
    if not isinstance(input_list, list):
        return
    for item in input_list:
        if not isinstance(item, dict):
            continue
        role = item.get("role")
        if role in ("system", "developer", "user", "assistant"):
            item.setdefault("type", "message")
            item.setdefault("id", "msg_" + gen_uuid())
            # Codex 用 developer 承载系统指令
            if role == "system":
                item["role"] = "developer"
            # content 统一成数组形式
            content = item.get("content")
            if isinstance(content, str):
                item["content"] = [{"type": "input_text", "text": content}]


def transform_body_for_codex(body_data, session_id, thread_id, turn_id):
    model = body_data.get("model", CODEX_DEFAULT_MODEL)
    reasoning_effort = (
        (body_data.get("reasoning") or {}).get("effort", CODEX_REASONING["effort"])
    )

    normalize_input_messages(body_data.get("input"))

    body_data.setdefault("reasoning", dict(CODEX_REASONING))
    body_data.setdefault("include", list(CODEX_INCLUDE))
    body_data.setdefault("text", dict(CODEX_TEXT))
    body_data.setdefault("tool_choice", "auto")
    body_data.setdefault("parallel_tool_calls", True)
    body_data.setdefault("store", False)

    if CODEX_DROP_MAX_OUTPUT_TOKENS:
        body_data.pop("max_output_tokens", None)

    if "client_metadata" not in body_data:
        turn_meta = build_turn_metadata(
            session_id, thread_id, turn_id, model, reasoning_effort
        )
        body_data["client_metadata"] = {
            "x-codex-turn-metadata": json.dumps(turn_meta, ensure_ascii=False),
            "turn_id": turn_id,
            "thread_id": thread_id,
            "root_turn_id": turn_id,
            "x-codex-installation-id": CODEX_INSTALLATION_ID,
            "originator": CODEX_ORIGINATOR,
            "session_id": session_id,
            "x-codex-window-id": f"{session_id}:0",
        }

    return body_data


# ==================== 代理主体 ====================


@asynccontextmanager
async def lifespan(app):
    app.state.client = httpx.AsyncClient(
        timeout=httpx.Timeout(
            connect=30.0,
            read=600.0,
            write=60.0,
            pool=30.0,
        ),
        trust_env=TRUST_ENV,
        follow_redirects=False,
    )

    if SAVE_LOG:
        LOG_DIR.mkdir(parents=True, exist_ok=True)

    yield

    await app.state.client.aclose()


app = FastAPI(lifespan=lifespan)


@app.get("/")
async def index():
    return {
        "status": "running",
        "upstream": UPSTREAM,
        "log_dir": str(LOG_DIR),
        "mimic_codex": MIMIC_CODEX,
    }


@app.api_route(
    "/v1/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
)
async def proxy(path: str, request: Request):
    client = request.app.state.client

    url = f"{UPSTREAM}/v1/{path}"

    original_body = await request.body()

    original_headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in EXCLUDED_HEADERS
    }
    original_headers["accept-encoding"] = "identity"

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    safe_headers = redact_headers(request.headers)

    # 尝试解析请求体
    try:
        parsed = json.loads(original_body)
    except Exception:
        parsed = None

    # 日志记录：客户端发来的原始请求体（脱敏）
    if isinstance(parsed, dict):
        log_body = redact_json(parsed)
    else:
        log_body = {"non_json_body": True, "size": len(original_body)}

    # 判断是否需要伪装成 Codex
    mimic = (
        MIMIC_CODEX
        and isinstance(parsed, dict)
        and is_dsh_request(request.headers)
    )

    if mimic:
        session_id = extract_session_id(request.headers, parsed)
        thread_id = request.headers.get("thread-id") or session_id
        turn_id = gen_uuid()
        model = parsed.get("model", CODEX_DEFAULT_MODEL)
        reasoning_effort = (
            (parsed.get("reasoning") or {}).get("effort", CODEX_REASONING["effort"])
        )

        headers = build_codex_headers(
            original_headers,
            session_id,
            thread_id,
            turn_id,
            model,
            reasoning_effort,
        )
        transformed = transform_body_for_codex(
            parsed, session_id, thread_id, turn_id
        )
        forward_body = json.dumps(transformed, ensure_ascii=False).encode("utf-8")
        forward_headers_log = redact_headers(headers)
    else:
        headers = original_headers
        forward_body = original_body
        forward_headers_log = None

    log_data = {
        "timestamp": timestamp,
        "method": request.method,
        "url": url,
        "headers": safe_headers,
        "body_size": len(original_body),
        "body": log_body,
        "mimicked_as_codex": mimic,
    }
    if forward_headers_log is not None:
        log_data["forward_headers"] = forward_headers_log
        log_data["forward_body_size"] = len(forward_body)

    log_file = LOG_DIR / f"{timestamp}.json"

    print("\n" + "=" * 70)
    print(f"[时间] {timestamp}")
    print(f"[方法] {request.method}")
    print(f"[地址] {url}")
    print(f"[请求大小] {len(original_body)} bytes")
    if mimic:
        print(
            f"[伪装] DeepSeek Harness -> Codex Desktop"
            f"（转发大小 {len(forward_body)} bytes）"
        )

    print("\n========== 请求头 ==========")
    for k, v in safe_headers.items():
        print(f"{k}: {v}")

    if PRINT_BODY:
        print("\n========== 请求体 ==========")
        print(json.dumps(log_body, ensure_ascii=False, indent=2))

    def save_capture():
        if SAVE_LOG:
            try:
                log_file.write_text(
                    json.dumps(log_data, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                print(f"[日志文件] {log_file}")
            except OSError as e:
                print(f"[日志保存失败] {e}")

    save_capture()

    try:
        upstream_request = client.build_request(
            method=request.method,
            url=url,
            headers=headers,
            params=request.query_params.multi_items(),
            content=forward_body,
        )

        resp = await client.send(upstream_request, stream=True)

        print("\n========== 上游响应 ==========")
        print(f"[状态码] HTTP {resp.status_code}")
        print(f"[响应类型] {resp.headers.get('content-type')}")

        log_data["response_status"] = resp.status_code
        log_data["response_headers"] = redact_headers(resp.headers)

        response_headers = {
            k: v
            for k, v in resp.headers.items()
            if k.lower() not in EXCLUDED_HEADERS
        }

        # 上游错误响应
        if resp.status_code >= 400:
            try:
                error_body = await resp.aread()
                try:
                    error_text = json.dumps(
                        redact_json(json.loads(error_body)),
                        ensure_ascii=False,
                    )
                except Exception:
                    error_text = "[非 JSON 错误响应]"

                print(f"[上游错误] {error_text}")
                log_data["response_error"] = error_text
                save_capture()

                response_headers.pop("content-encoding", None)

                return Response(
                    content=error_body,
                    status_code=resp.status_code,
                    headers=response_headers,
                )
            finally:
                await resp.aclose()

        save_capture()

        # 正常响应及 SSE 流式转发
        return StreamingResponse(
            resp.aiter_raw(),
            status_code=resp.status_code,
            headers=response_headers,
            background=BackgroundTask(resp.aclose),
        )

    except httpx.RequestError as e:
        print("\n========== 连接错误 ==========")
        print(f"[错误类型] {type(e).__name__}")
        print(f"[错误详情] {repr(e)}")
        traceback.print_exc()

        log_data["proxy_error"] = {
            "type": type(e).__name__,
            "message": str(e),
        }
        save_capture()

        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "message": str(e),
                    "type": type(e).__name__,
                    "code": "proxy_connection_failed",
                }
            },
        )


if __name__ == "__main__":
    print("=" * 70)
    print("星驰 API 请求抓包反代")
    print(f"监听地址: http://{HOST}:{PORT}/v1")
    print(f"上游地址: {UPSTREAM}")
    print(f"日志目录: {LOG_DIR}")
    print(f"系统代理: {TRUST_ENV}")
    print(f"Codex 伪装: {'开启' if MIMIC_CODEX else '关闭'}")
    print("=" * 70)

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        log_level="info",
    )