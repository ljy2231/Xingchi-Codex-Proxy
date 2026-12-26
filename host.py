import json
import uuid
import time
import httpx
import uvicorn
import traceback
from pathlib import Path
from datetime import datetime, timedelta
from contextlib import asynccontextmanager
from typing import Dict, Any, Optional, Tuple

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
MAX_LOG_FILES = 1000  # 最多保留日志文件数
LOG_RETENTION_DAYS = 7  # 日志保留天数

# ==================== Codex 伪装配置 ====================

# 伪装成 Codex Desktop（必须为 True）
MIMIC_CODEX = True

# 默认模型（当请求中没有 model 时使用）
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

# 是否伪造 compact 会话压缩请求
ENABLE_COMPACT_MIMIC = True

# 内存优化配置
MAX_BODY_SIZE_LOG = 1024 * 1024  # 1MB 以上请求体不打印到控制台
MAX_BODY_SIZE_SAVE = 100 * 1024 * 1024  # 100MB 以上请求体不保存日志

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


def redact_json(value: Any) -> Any:
    """对 JSON 数据进行敏感字段脱敏"""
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


def redact_headers(headers) -> Dict[str, str]:
    """对请求头进行敏感字段脱敏"""
    return {
        k: "[REDACTED]" if k.lower() in SENSITIVE_HEADERS else v
        for k, v in headers.items()
    }


def gen_uuid() -> str:
    """生成 UUID"""
    return str(uuid.uuid4())


def extract_session_id(raw_headers, body_data: Optional[Dict[str, Any]]) -> str:
    """从请求头或请求体中提取 session_id"""
    sid = raw_headers.get("session-id", "") or ""
    if sid.startswith("session-"):
        sid = sid[len("session-"):]
    
    if not sid and isinstance(body_data, dict):
        sid = body_data.get("prompt_cache_key", "") or ""
        if sid.startswith("session-"):
            sid = sid[len("session-"):]
    
    return sid or gen_uuid()


def extract_thread_id(raw_headers, session_id: str) -> str:
    """从请求头或 session_id 提取 thread_id"""
    thread_id = raw_headers.get("thread-id") or ""
    return thread_id or session_id


def build_turn_metadata(
    session_id: str,
    thread_id: str,
    turn_id: str,
    model: str,
    reasoning_effort: str,
    is_compact: bool = False
) -> Dict[str, Any]:
    """构建 turn 元数据"""
    metadata = {
        "installation_id": CODEX_INSTALLATION_ID,
        "session_id": session_id,
        "thread_id": thread_id,
        "agent_name": "/root",
        "turn_id": turn_id,
        "window_id": f"{session_id}:0",
        "window_number": 0,
        "context_window_id": gen_uuid(),
        "request_kind": "compact" if is_compact else "turn",
        "history_initialization": "new",
        "root_turn_id": turn_id,
        "thread_source": "user",
        "turn_trigger": "compact" if is_compact else "composer",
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
    
    if is_compact:
        metadata["compact"] = True
    
    return metadata


def normalize_input_messages(input_list: list) -> None:
    """把 DSH 的 input 消息按 Codex 风格补齐/改写"""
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


def build_codex_headers(
    headers: dict,
    session_id: str,
    thread_id: str,
    turn_id: str,
    model: str,
    reasoning_effort: str,
    is_compact: bool = False
) -> Dict[str, str]:
    """构建 Codex 格式的请求头"""
    # 先剔除 DSH 特有头和将要重写的头
    drop_prefixes = ("x-stainless",)
    drop_exact = {
        "user-agent", "accept", "originator",
        "session-id", "thread-id", "x-client-request-id",
        "x-codex-beta-features", "x-codex-exclude",
        "x-codex-exclude-stream-fields", "x-codex-window-id",
        "x-codex-turn-metadata",
        "x-codex-request-type",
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
    cleaned["session-id"] = f"session-{session_id}"
    cleaned["thread-id"] = thread_id
    cleaned["x-client-request-id"] = session_id
    cleaned["x-codex-beta-features"] = "remote_compaction_v2"
    cleaned["x-codex-exclude"] = "tools,usage.attribution"
    cleaned["x-codex-exclude-stream-fields"] = (
        "delta.sequence_number,reasoning.added.encrypted_content"
    )
    cleaned["x-codex-window-id"] = f"{session_id}:0"
    cleaned["x-codex-request-type"] = "compact" if is_compact else "turn"
    
    # 构建 turn metadata
    turn_meta = build_turn_metadata(
        session_id, thread_id, turn_id, model, reasoning_effort, is_compact
    )
    cleaned["x-codex-turn-metadata"] = json.dumps(turn_meta, ensure_ascii=False)
    cleaned["accept-encoding"] = "identity"
    return cleaned


def transform_body_for_codex(
    body_data: Dict[str, Any],
    session_id: str,
    thread_id: str,
    turn_id: str,
    is_compact: bool = False
) -> Dict[str, Any]:
    """转换请求体为 Codex 格式"""
    model = body_data.get("model", CODEX_DEFAULT_MODEL)
    reasoning_effort = (
        (body_data.get("reasoning") or {}).get("effort", CODEX_REASONING["effort"])
    )

    # 处理 input 消息
    normalize_input_messages(body_data.get("input"))

    # 设置默认字段
    body_data.setdefault("reasoning", dict(CODEX_REASONING))
    body_data.setdefault("include", list(CODEX_INCLUDE))
    body_data.setdefault("text", dict(CODEX_TEXT))
    body_data.setdefault("tool_choice", "auto")
    body_data.setdefault("parallel_tool_calls", True)
    body_data.setdefault("store", False)

    # 删除 max_output_tokens（Codex 不带这个字段）
    if CODEX_DROP_MAX_OUTPUT_TOKENS:
        body_data.pop("max_output_tokens", None)

    # 处理 compact 特定字段
    if is_compact:
        body_data.pop("input", None)
        body_data.pop("max_output_tokens", None)
        body_data.setdefault("compact", True)
        body_data.setdefault("window_id", f"{session_id}:0")
        body_data.setdefault("thread_id", thread_id)

    # 添加 client_metadata
    if "client_metadata" not in body_data:
        turn_meta = build_turn_metadata(
            session_id, thread_id, turn_id, model, reasoning_effort, is_compact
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


def is_compact_request(body_data: Dict[str, Any]) -> bool:
    """判断是否是 compact 会话压缩请求"""
    if not isinstance(body_data, dict):
        return False
    
    # 检查请求体中是否有 compact 字段
    if body_data.get("type") == "compact":
        return True
    
    if "compact" in body_data and body_data["compact"] is True:
        return True
    
    # 检查 input 是否为空
    input_data = body_data.get("input")
    if isinstance(input_data, list) and len(input_data) == 0:
        return True
    
    return False


def cleanup_old_logs(log_dir: Path, max_files: int = MAX_LOG_FILES, days: int = LOG_RETENTION_DAYS):
    """清理过期日志文件"""
    try:
        cutoff_time = time.time() - (days * 86400)
        files = list(log_dir.glob("*.json"))
        
        # 按修改时间排序，保留最新的 max_files 个
        if len(files) > max_files:
            files.sort(key=lambda f: f.stat().st_mtime)
            files_to_delete = files[:-max_files]
            for file in files_to_delete:
                if file.stat().st_mtime < cutoff_time:
                    try:
                        file.unlink()
                    except Exception:
                        pass
        else:
            # 即使文件数未超过 max_files，也删除超过保留天数的文件
            for file in files:
                if file.stat().st_mtime < cutoff_time:
                    try:
                        file.unlink()
                    except Exception:
                        pass
    except Exception as e:
        print(f"[日志清理失败] {e}")


# ==================== DSH 到 Codex 转换器 ====================

class CodexResponseConverter:
    """将 DeepSeek Harness 响应转换为 Codex Desktop 响应格式"""

    def __init__(self):
        self.turn_id = gen_uuid()
        self.installation_id = CODEX_INSTALLATION_ID
        self.session_id = ""
        self.thread_id = ""

    def set_session_info(self, session_id: str, thread_id: str):
        self.session_id = session_id
        self.thread_id = thread_id

    def convert_chunk(self, chunk: bytes) -> list:
        """转换单个 SSE 事件块，返回 Codex 格式的事件列表"""
        try:
            text = chunk.decode("utf-8").strip()
            if not text:
                return []

            # 解析 SSE 事件
            if text.startswith("data: "):
                data_str = text[6:]
                if data_str == "[DONE]":
                    return [{"id": self.turn_id, "object": "chat.completion.chunk", "created": int(time.time()), "model": CODEX_DEFAULT_MODEL, "choices": [{"index": 0, "delta": {"content": ""}, "finish_reason": "stop"}]}]

                try:
                    dsh_event = json.loads(data_str)
                    return self.convert_dsh_event(dsh_event)
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            print(f"[转换错误] {e}")

        return []

    def convert_dsh_event(self, event: dict) -> list:
        """转换 DSH 事件为 Codex 格式"""
        events = []
        event_type = event.get("type", "")

        if event_type == "message":
            # 主要响应消息
            content_list = event.get("content", [])
            text_content = ""
            if isinstance(content_list, list) and len(content_list) > 0:
                first_item = content_list[0] if isinstance(content_list, list) else content_list
                if isinstance(first_item, dict):
                    text_content = first_item.get("text", "")
                elif isinstance(first_item, str):
                    text_content = first_item

            if text_content:
                events.append({
                    "id": self.turn_id,
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": event.get("model", CODEX_DEFAULT_MODEL),
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "content": text_content,
                            "role": "assistant"
                        },
                        "finish_reason": None
                    }]
                })

            # 完成事件
            status = event.get("status", "")
            if status == "completed":
                events.append({
                    "id": self.turn_id,
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": event.get("model", CODEX_DEFAULT_MODEL),
                    "choices": [{
                        "index": 0,
                        "delta": {"content": ""},
                        "finish_reason": "stop"
                    }]
                })

        elif event_type == "reasoning":
            # 推理内容（如果有 encrypted_content）
            content_list = event.get("content", [])
            if isinstance(content_list, list) and len(content_list) > 0:
                first_item = content_list[0] if isinstance(content_list, list) else content_list
                if isinstance(first_item, dict):
                    text_content = first_item.get("text", "")
                elif isinstance(first_item, str):
                    text_content = first_item

                if text_content:
                    events.append({
                        "id": self.turn_id,
                        "object": "chat.completion.chunk",
                        "created": int(time.time()),
                        "model": event.get("model", CODEX_DEFAULT_MODEL),
                        "choices": [{
                            "index": 0,
                            "delta": {
                                "content": text_content,
                                "role": "assistant"
                            },
                            "finish_reason": None
                        }]
                    })

        elif event_type == "function_call":
            # 函数调用 - 转换为工具调用
            events.append({
                "id": self.turn_id,
                "object": "chat.completion.chunk",
                "created": int(time.time()),
                "model": event.get("model", CODEX_DEFAULT_MODEL),
                "choices": [{
                    "index": 0,
                    "delta": {
                        "content": "",
                        "tool_calls": [{
                            "index": 0,
                            "id": event.get("id", ""),
                            "type": "function",
                            "function": {
                                "name": event.get("name", ""),
                                "arguments": event.get("arguments", "{}")
                            }
                        }]
                    },
                    "finish_reason": None
                }]
            })

        elif event_type == "function_call_output":
            # 函数调用输出
            output = event.get("output", "")
            events.append({
                "id": self.turn_id,
                "object": "chat.completion.chunk",
                "created": int(time.time()),
                "model": event.get("model", CODEX_DEFAULT_MODEL),
                "choices": [{
                    "index": 0,
                    "delta": {
                        "content": "",
                        "tool_calls": [{
                            "index": 0,
                            "function": {
                                "name": "",
                                "arguments": output
                            }
                        }]
                    },
                    "finish_reason": None
                }]
            })

        return events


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
        limits=httpx.Limits(
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=60.0,
        ),
    )

    if SAVE_LOG:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        cleanup_old_logs(LOG_DIR)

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
    
    # 优化：流式读取请求体，避免一次性加载大文件
    original_body = b""
    body_size = 0
    async for chunk in request.stream():
        if isinstance(chunk, bytes):
            original_body += chunk
            body_size += len(chunk)
        else:
            # 如果是字符串，转换为 bytes
            original_body += chunk.encode("utf-8")
            body_size += len(chunk)
        # 防止内存溢出：限制请求体大小
        if body_size > MAX_BODY_SIZE_SAVE:
            break

    # 如果请求体太大，只保存前几KB用于调试
    if body_size > MAX_BODY_SIZE_SAVE:
        original_body = original_body[:1024 * 1024]  # 限制为 1MB

    original_headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in EXCLUDED_HEADERS
    }
    original_headers["accept-encoding"] = "identity"

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    safe_headers = redact_headers(request.headers)

    # 尝试解析请求体
    parsed = None
    try:
        if body_size < 10 * 1024 * 1024:  # 10MB 以下才尝试解析 JSON
            parsed = json.loads(original_body)
    except Exception:
        pass

    # 日志记录：客户端发来的原始请求体（脱敏）
    log_body = {}
    if isinstance(parsed, dict):
        log_body = redact_json(parsed)
    else:
        log_body = {"non_json_body": True, "size": body_size}

    # 强制开启 Codex 伪装（所有请求都伪装）
    mimic = MIMIC_CODEX and isinstance(parsed, dict)
    
    # 判断是否是 compact 请求
    is_compact = ENABLE_COMPACT_MIMIC and mimic and is_compact_request(parsed)

    if mimic:
        session_id = extract_session_id(request.headers, parsed)
        thread_id = extract_thread_id(request.headers, session_id)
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
            is_compact=is_compact
        )
        
        transformed = transform_body_for_codex(
            parsed, session_id, thread_id, turn_id, is_compact=is_compact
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
        "body_size": body_size,
        "body": log_body,
        "mimicked_as_codex": mimic,
        "is_compact": is_compact,
    }
    
    if forward_headers_log is not None:
        log_data["forward_headers"] = forward_headers_log
        log_data["forward_body_size"] = len(forward_body)

    log_file = LOG_DIR / f"{timestamp}.json"

    # 控制台输出优化：大请求体只打印摘要
    print("\n" + "=" * 70)
    print(f"[时间] {timestamp}")
    print(f"[方法] {request.method}")
    print(f"[地址] {url}")
    print(f"[请求大小] {body_size / 1024:.2f} KB")
    
    if mimic:
        request_type = "COMPACT" if is_compact else "TURN"
        print(
            f"[伪装] DeepSeek Harness -> Codex Desktop ({request_type})"
            f"（转发大小 {len(forward_body) / 1024:.2f} KB）"
        )

    print("\n========== 请求头 ==========")
    for k, v in safe_headers.items():
        print(f"{k}: {v}")

    if PRINT_BODY:
        if body_size < MAX_BODY_SIZE_LOG:
            print("\n========== 请求体 ==========")
            print(json.dumps(log_body, ensure_ascii=False, indent=2)[:5000])
        else:
            print("\n========== 请求体 ==========")
            print(f"请求体过大 ({body_size / 1024:.2f} KB)，已跳过打印")

    def save_capture():
        if SAVE_LOG:
            try:
                # 大日志文件只保存摘要
                log_size = len(json.dumps(log_data, ensure_ascii=False))
                if log_size < MAX_BODY_SIZE_SAVE:
                    log_file.write_text(
                        json.dumps(log_data, ensure_ascii=False, indent=2),
                        encoding="utf-8",
                    )
                    print(f"[日志文件] {log_file}")
                else:
                    # 保存摘要信息
                    summary_data = {
                        **log_data,
                        "body": "[请求体过大，已跳过]",
                        "forward_body_size": 0,
                    }
                    log_file.write_text(
                        json.dumps(summary_data, ensure_ascii=False, indent=2),
                        encoding="utf-8",
                    )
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

        # 判断是否需要转换为 Codex 格式
        content_type = resp.headers.get("content-type", "")
        needs_conversion = mimic and "text/event-stream" in content_type

        # 上游错误响应：必须确保流被完全读取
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
                    background=BackgroundTask(lambda: resp.aclose()),
                )
            except Exception as e:
                traceback.print_exc()
                log_data["proxy_error"] = {
                    "type": "ResponseReadError",
                    "message": str(e),
                }
                save_capture()
                
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": {
                            "message": f"Failed to read response: {str(e)}",
                            "type": "ResponseReadError",
                            "code": "response_read_failed",
                        }
                    },
                )
            finally:
                await resp.aclose()

        save_capture()

        # 正常响应：根据是否需要转换来处理
        if needs_conversion:
            # 流式转换为 Codex 格式
            async def convert_to_codex_stream():
                try:
                    codex_converter = CodexResponseConverter()
                    codex_converter.set_session_info(session_id, thread_id)
                    async for chunk in resp.aiter_raw():
                        # 转换每个 SSE 事件
                        converted = codex_converter.convert_chunk(chunk)
                        if converted:
                            for codex_event in converted:
                                yield f"data: {json.dumps(codex_event, ensure_ascii=False)}\n\n".encode("utf-8")
                    # 发送结束事件
                    yield b"data: [DONE]\n\n"
                except Exception as e:
                    print(f"[流转换错误] {e}")
                    traceback.print_exc()
                finally:
                    try:
                        await resp.aclose()
                    except Exception:
                        pass

            response_headers["content-type"] = "text/event-stream"
            return StreamingResponse(
                convert_to_codex_stream(),
                status_code=resp.status_code,
                headers=response_headers,
            )
        else:
            # 正常转发
            async def cleanup_response():
                try:
                    await resp.aclose()
                except Exception as e:
                    print(f"[响应清理错误] {e}")

            return StreamingResponse(
                resp.aiter_raw(),
                status_code=resp.status_code,
                headers=response_headers,
                background=BackgroundTask(cleanup_response),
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
    print("星驰 API 请求抓包反代（全 Codex 伪装版）")
    print(f"监听地址: http://{HOST}:{PORT}/v1")
    print(f"上游地址: {UPSTREAM}")
    print(f"日志目录: {LOG_DIR}")
    print(f"系统代理: {TRUST_ENV}")
    print(f"Codex 伪装: 开启（全请求强制伪装）")
    print(f"会话压缩伪装: {'开启' if ENABLE_COMPACT_MIMIC else '关闭'}")
    print(f"最大请求体: {MAX_BODY_SIZE_SAVE / 1024 / 1024} MB")
    print(f"最大日志文件: {MAX_LOG_FILES}")
    print(f"日志保留天数: {LOG_RETENTION_DAYS}")
    print("=" * 70)

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        log_level="info",
    )