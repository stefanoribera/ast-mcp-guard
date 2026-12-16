"""Protocol firewall enforcing Origin allowlist, stateless invariants, and SEP-2243."""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import ClassVar

from mcp.shared.inbound import (
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    NAME_BEARING_METHODS,
    decode_header_value,
    find_duplicated_routing_header,
)
from mcp.types import PROTOCOL_VERSION_META_KEY
from mcp.types.jsonrpc import (
    HEADER_MISMATCH,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    UNSUPPORTED_PROTOCOL_VERSION,
)
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ast_mcp_guard.mcp.config import MCPGuardErrorCode, MCPServerConfig


@dataclass(frozen=True, slots=True)
class FirewallRejection:
    """Structured HTTP + JSON-RPC 2.0 rejection produced by the protocol firewall."""

    http_status: int
    jsonrpc_code: int
    message: str
    data: dict[str, object] | None = None
    extra_headers: tuple[tuple[bytes, bytes], ...] = ()


class ProtocolFirewall:
    """Stateless validator for DNS-rebinding Origin checks and SEP-2243 header alignment."""

    MCP_ENDPOINT_PATH: ClassVar[str] = "/mcp"
    SSE_DEPRECATED_PREFIX: ClassVar[str] = "/sse"
    MCP_SESSION_ID_HEADER: ClassVar[str] = "mcp-session-id"
    MAX_TCP_PORT: ClassVar[int] = 65535
    HTTP_OK: ClassVar[int] = 200
    HTTP_BAD_REQUEST: ClassVar[int] = 400
    HTTP_FORBIDDEN: ClassVar[int] = 403
    HTTP_NOT_FOUND: ClassVar[int] = 404
    HTTP_METHOD_NOT_ALLOWED: ClassVar[int] = 405
    HTTP_PAYLOAD_TOO_LARGE: ClassVar[int] = 413

    @classmethod
    def has_control_chars(cls, value: str) -> bool:
        """Return True if value contains ASCII control characters or DEL."""
        return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)

    @classmethod
    def is_origin_allowed(cls, origin: str, allowed_origins: Sequence[str]) -> bool:
        """Validate an Origin header against the explicit allowlist (anti-DNS-rebinding)."""
        if not origin or origin != origin.strip() or cls.has_control_chars(origin):
            return False
        if origin.lower() == "null":
            return False

        for allowed in allowed_origins:
            if origin == allowed:
                return True
            if allowed.endswith(":*"):
                base = allowed[:-2]
                prefix = f"{base}:"
                if origin.startswith(prefix):
                    port_part = origin[len(prefix) :]
                    if port_part.isascii() and port_part.isdigit():
                        port_num = int(port_part)
                        if 1 <= port_num <= cls.MAX_TCP_PORT:
                            return True
        return False

    @classmethod
    def validate_sep2243_headers(
        cls,
        raw_headers: Sequence[tuple[str, str]],
        body: Mapping[str, object],
        config: MCPServerConfig,
    ) -> FirewallRejection | None:
        """Validate stateless invariants and SEP-2243 header-body parity."""
        duplicated = find_duplicated_routing_header(raw_headers)
        if duplicated is not None:
            return FirewallRejection(
                http_status=cls.HTTP_BAD_REQUEST,
                jsonrpc_code=HEADER_MISMATCH,
                message=f"Duplicate routing header forbidden: {duplicated}",
                data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH), "header": duplicated},
            )

        folded: dict[str, str] = {}
        for name, value in raw_headers:
            lower_name = name.lower()
            if lower_name == cls.MCP_SESSION_ID_HEADER:
                return FirewallRejection(
                    http_status=cls.HTTP_BAD_REQUEST,
                    jsonrpc_code=INVALID_REQUEST,
                    message="Mcp-Session-Id header is forbidden in stateless MCP 2026-07-28 mode",
                    data={"code": str(MCPGuardErrorCode.SESSION_HEADER_FORBIDDEN)},
                )
            folded[lower_name] = value

        for routing_header in (MCP_PROTOCOL_VERSION_HEADER, MCP_METHOD_HEADER, MCP_NAME_HEADER):
            if routing_header in folded and cls.has_control_chars(folded[routing_header]):
                return FirewallRejection(
                    http_status=cls.HTTP_BAD_REQUEST,
                    jsonrpc_code=HEADER_MISMATCH,
                    message=f"Invalid control characters in {routing_header} header",
                    data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH), "header": routing_header},
                )

        version_header = folded.get(MCP_PROTOCOL_VERSION_HEADER)
        if not version_header:
            return FirewallRejection(
                http_status=cls.HTTP_BAD_REQUEST,
                jsonrpc_code=HEADER_MISMATCH,
                message=f"Missing required {MCP_PROTOCOL_VERSION_HEADER} header",
                data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
            )

        params_raw = body.get("params")
        if isinstance(params_raw, Mapping):
            meta_raw = params_raw.get("_meta")
            if isinstance(meta_raw, Mapping) and PROTOCOL_VERSION_META_KEY in meta_raw:
                body_version = meta_raw.get(PROTOCOL_VERSION_META_KEY)
                if body_version != version_header:
                    return FirewallRejection(
                        http_status=cls.HTTP_BAD_REQUEST,
                        jsonrpc_code=HEADER_MISMATCH,
                        message=(
                            f"{MCP_PROTOCOL_VERSION_HEADER} header does not match "
                            f"params._meta['{PROTOCOL_VERSION_META_KEY}']"
                        ),
                        data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
                    )

        if version_header != config.SUPPORTED_PROTOCOL_VERSION:
            return FirewallRejection(
                http_status=cls.HTTP_BAD_REQUEST,
                jsonrpc_code=UNSUPPORTED_PROTOCOL_VERSION,
                message="Unsupported protocol version",
                data={
                    "supported": [config.SUPPORTED_PROTOCOL_VERSION],
                    "requested": version_header,
                },
            )

        method = body.get("method")
        if not isinstance(method, str) or not method:
            return FirewallRejection(
                http_status=cls.HTTP_BAD_REQUEST,
                jsonrpc_code=INVALID_REQUEST,
                message="JSON-RPC request must include a non-empty string 'method'",
            )

        method_header = folded.get(MCP_METHOD_HEADER)
        if method_header is None or method_header != method:
            return FirewallRejection(
                http_status=cls.HTTP_BAD_REQUEST,
                jsonrpc_code=HEADER_MISMATCH,
                message=f"{MCP_METHOD_HEADER} header does not match JSON-RPC body method",
                data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
            )

        if method == "initialize":
            return FirewallRejection(
                http_status=cls.HTTP_NOT_FOUND,
                jsonrpc_code=METHOD_NOT_FOUND,
                message="initialize handshake is disabled in stateless MCP 2026-07-28 mode",
            )
        if method == "notifications/initialized":
            return FirewallRejection(
                http_status=cls.HTTP_BAD_REQUEST,
                jsonrpc_code=INVALID_REQUEST,
                message="notifications/initialized is invalid in stateless MCP 2026-07-28 mode",
            )

        name_key = NAME_BEARING_METHODS.get(method)
        raw_name_header = folded.get(MCP_NAME_HEADER)
        if name_key is not None:
            if not isinstance(params_raw, Mapping):
                return FirewallRejection(
                    http_status=cls.HTTP_BAD_REQUEST,
                    jsonrpc_code=HEADER_MISMATCH,
                    message=f"Method '{method}' requires params object with '{name_key}'",
                    data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
                )
            body_name = params_raw.get(name_key)
            if not isinstance(body_name, str) or not body_name:
                return FirewallRejection(
                    http_status=cls.HTTP_BAD_REQUEST,
                    jsonrpc_code=HEADER_MISMATCH,
                    message=f"Method '{method}' requires non-empty string params.{name_key}",
                    data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
                )
            if raw_name_header is None:
                return FirewallRejection(
                    http_status=cls.HTTP_BAD_REQUEST,
                    jsonrpc_code=HEADER_MISMATCH,
                    message=f"Missing required {MCP_NAME_HEADER} header for '{method}'",
                    data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
                )
            decoded_name = decode_header_value(raw_name_header)
            if decoded_name is None or decoded_name != body_name:
                return FirewallRejection(
                    http_status=cls.HTTP_BAD_REQUEST,
                    jsonrpc_code=HEADER_MISMATCH,
                    message=(
                        f"{MCP_NAME_HEADER} header does not match "
                        f"JSON-RPC body params.{name_key}"
                    ),
                    data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
                )
        elif raw_name_header is not None:
            return FirewallRejection(
                http_status=cls.HTTP_BAD_REQUEST,
                jsonrpc_code=HEADER_MISMATCH,
                message=f"Unexpected {MCP_NAME_HEADER} header for method '{method}'",
                data={"code": str(MCPGuardErrorCode.HEADER_MISMATCH)},
            )

        return None


class ProtocolFirewallMiddleware:
    """ASGI middleware enforcing Origin allowlist, SEP-2243 parity, and stateless bounds."""

    def __init__(self, app: ASGIApp, config: MCPServerConfig) -> None:
        """Bind the firewall middleware to an ASGI application and immutable config."""
        self._app = app
        self._config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Enforce stateless MCP 2026-07-28 transport rules on HTTP requests."""
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        async def guarded_send(message: Message) -> None:
            if message.get("type") == "http.response.start":
                raw_resp_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                filtered = [
                    (name, val)
                    for name, val in raw_resp_headers
                    if name.lower() != b"mcp-session-id"
                ]
                message = {**message, "headers": filtered}
            await send(message)

        path = str(scope.get("path", ""))
        if path == ProtocolFirewall.SSE_DEPRECATED_PREFIX or path.startswith(
            f"{ProtocolFirewall.SSE_DEPRECATED_PREFIX}/"
        ):
            await self._send_jsonrpc_error(
                guarded_send,
                FirewallRejection(
                    http_status=ProtocolFirewall.HTTP_NOT_FOUND,
                    jsonrpc_code=METHOD_NOT_FOUND,
                    message="Deprecated GET /sse transport is disabled in MCP 2026-07-28 mode",
                ),
                request_id=None,
            )
            return

        if path not in (
            ProtocolFirewall.MCP_ENDPOINT_PATH,
            f"{ProtocolFirewall.MCP_ENDPOINT_PATH}/",
        ):
            await self._app(scope, receive, guarded_send)
            return

        raw_header_pairs: list[tuple[str, str]] = [
            (k.decode("latin-1"), v.decode("latin-1")) for k, v in scope.get("headers", [])
        ]
        origin_rejection = self._check_origin(raw_header_pairs)
        if origin_rejection is not None:
            await self._send_jsonrpc_error(guarded_send, origin_rejection, request_id=None)
            return

        http_method = str(scope.get("method", "")).upper()
        if http_method != "POST":
            await self._send_jsonrpc_error(
                guarded_send,
                FirewallRejection(
                    http_status=ProtocolFirewall.HTTP_METHOD_NOT_ALLOWED,
                    jsonrpc_code=INVALID_REQUEST,
                    message="Only POST is allowed on /mcp in stateless MCP 2026-07-28 mode",
                    extra_headers=((b"allow", b"POST"),),
                ),
                request_id=None,
            )
            return

        body_bytes, size_rejection = await self._read_bounded_body(receive)
        if size_rejection is not None:
            await self._send_jsonrpc_error(guarded_send, size_rejection, request_id=None)
            return

        decoded_body, parse_rejection = self._parse_json_object(body_bytes)
        if parse_rejection is not None or decoded_body is None:
            await self._send_jsonrpc_error(
                guarded_send,
                parse_rejection
                if parse_rejection is not None
                else FirewallRejection(
                    http_status=ProtocolFirewall.HTTP_BAD_REQUEST,
                    jsonrpc_code=INVALID_REQUEST,
                    message="Invalid JSON-RPC request",
                ),
                request_id=None,
            )
            return

        raw_id = decoded_body.get("id")
        request_id: str | int | None = (
            raw_id if isinstance(raw_id, str | int) and not isinstance(raw_id, bool) else None
        )

        if decoded_body.get("jsonrpc") != "2.0":
            await self._send_jsonrpc_error(
                guarded_send,
                FirewallRejection(
                    http_status=ProtocolFirewall.HTTP_BAD_REQUEST,
                    jsonrpc_code=INVALID_REQUEST,
                    message="JSON-RPC 2.0 envelope required",
                ),
                request_id=request_id,
            )
            return

        sep_rejection = ProtocolFirewall.validate_sep2243_headers(
            raw_header_pairs,
            decoded_body,
            self._config,
        )
        if sep_rejection is not None:
            await self._send_jsonrpc_error(guarded_send, sep_rejection, request_id=request_id)
            return

        replayed = False

        async def replay_receive() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return await receive()

        await self._app(scope, replay_receive, guarded_send)

    def _check_origin(self, raw_headers: Sequence[tuple[str, str]]) -> FirewallRejection | None:
        origins = [val for name, val in raw_headers if name.lower() == "origin"]
        if len(origins) > 1:
            return FirewallRejection(
                http_status=ProtocolFirewall.HTTP_FORBIDDEN,
                jsonrpc_code=INVALID_REQUEST,
                message="Multiple Origin headers are forbidden",
                data={"code": str(MCPGuardErrorCode.ORIGIN_FORBIDDEN)},
            )
        if not origins:
            if self._config.require_origin:
                return FirewallRejection(
                    http_status=ProtocolFirewall.HTTP_FORBIDDEN,
                    jsonrpc_code=INVALID_REQUEST,
                    message="Origin header is required",
                    data={"code": str(MCPGuardErrorCode.ORIGIN_FORBIDDEN)},
                )
            return None
        origin = origins[0]
        if not ProtocolFirewall.is_origin_allowed(origin, self._config.allowed_origins):
            return FirewallRejection(
                http_status=ProtocolFirewall.HTTP_FORBIDDEN,
                jsonrpc_code=INVALID_REQUEST,
                message="Origin not allowed",
                data={"code": str(MCPGuardErrorCode.ORIGIN_FORBIDDEN), "origin": origin},
            )
        return None

    async def _read_bounded_body(self, receive: Receive) -> tuple[bytes, FirewallRejection | None]:
        chunks: list[bytes] = []
        total_bytes = 0
        while True:
            message = await receive()
            if message.get("type") != "http.request":
                break
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                total_bytes += len(chunk)
                if total_bytes > self._config.max_request_body_bytes:
                    return (
                        b"",
                        FirewallRejection(
                            http_status=ProtocolFirewall.HTTP_PAYLOAD_TOO_LARGE,
                            jsonrpc_code=INVALID_REQUEST,
                            message="Request body exceeds maximum allowed size",
                        ),
                    )
                chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks), None

    @staticmethod
    def _parse_json_object(
        body_bytes: bytes,
    ) -> tuple[dict[str, object] | None, FirewallRejection | None]:
        try:
            text = body_bytes.decode("utf-8")
            decoded = json.loads(text)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return (
                None,
                FirewallRejection(
                    http_status=ProtocolFirewall.HTTP_BAD_REQUEST,
                    jsonrpc_code=PARSE_ERROR,
                    message="Parse error",
                ),
            )
        if not isinstance(decoded, dict):
            return (
                None,
                FirewallRejection(
                    http_status=ProtocolFirewall.HTTP_BAD_REQUEST,
                    jsonrpc_code=INVALID_REQUEST,
                    message="Body must be a single JSON-RPC 2.0 object",
                ),
            )
        return decoded, None

    @staticmethod
    async def _send_jsonrpc_error(
        send: Send,
        rejection: FirewallRejection,
        *,
        request_id: str | int | None,
    ) -> None:
        error_obj: dict[str, object] = {
            "code": rejection.jsonrpc_code,
            "message": rejection.message,
        }
        if rejection.data is not None:
            error_obj["data"] = rejection.data
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": error_obj,
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers: list[tuple[bytes, bytes]] = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            *rejection.extra_headers,
        ]
        await send(
            {
                "type": "http.response.start",
                "status": rejection.http_status,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})
