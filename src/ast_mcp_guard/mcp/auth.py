"""OAuth 2.1 asymmetric JWT access-token verification and principal extraction."""

from dataclasses import dataclass
from typing import ClassVar

import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.shared.exceptions import MCPError
from mcp.types.jsonrpc import INVALID_REQUEST

from ast_mcp_guard.mcp.config import MCPConfigError, MCPGuardErrorCode, MCPServerConfig


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Verified OAuth 2.1 principal bound to the current MCP request."""

    subject: str
    client_id: str
    tenant_id: str
    scopes: tuple[str, ...]


class JWTAccessTokenVerifier(TokenVerifier):
    """Fail-closed PyJWT verifier accepting asymmetric OAuth 2.1 bearer tokens only."""

    DEFAULT_LEEWAY_SECONDS: ClassVar[int] = 5
    REQUIRED_CLAIMS: ClassVar[tuple[str, ...]] = ("exp", "iat", "iss", "aud", "sub")
    ALLOWED_ASYMMETRIC_ALGORITHMS: ClassVar[frozenset[str]] = frozenset({"EdDSA", "ES256", "RS256"})

    def __init__(self, config: MCPServerConfig) -> None:
        """Bind the verifier to immutable server OAuth settings and public key PEM."""
        if not config.oauth_algorithms or not (
            set(config.oauth_algorithms) <= self.ALLOWED_ASYMMETRIC_ALGORITHMS
        ):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "JWTAccessTokenVerifier allows asymmetric algorithms only",
            )
        self._config = config
        self._public_key_pem_bytes = config.oauth_public_key_pem.encode("utf-8")

    async def verify_token(self, token: str) -> AccessToken | None:
        """Verify an asymmetric JWT bearer token; return None on any validation failure."""
        if (
            not isinstance(token, str)
            or not token
            or token != token.strip()
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in token)
        ):
            return None

        try:
            claims = jwt.decode(
                token,
                self._public_key_pem_bytes,
                algorithms=list(self._config.oauth_algorithms),
                audience=self._config.resource_server_url,
                issuer=self._config.oauth_issuer,
                leeway=self.DEFAULT_LEEWAY_SECONDS,
                options={"require": list(self.REQUIRED_CLAIMS)},
            )
        except jwt.PyJWTError:
            return None

        if not isinstance(claims, dict):
            return None

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip() or sub != sub.strip():
            return None

        iss = claims.get("iss")
        if not isinstance(iss, str) or iss != self._config.oauth_issuer:
            return None

        tenant_id = claims.get("tenant_id")
        if (
            not isinstance(tenant_id, str)
            or not tenant_id.strip()
            or tenant_id != tenant_id.strip()
        ):
            return None

        exp_raw = claims.get("exp")
        iat_raw = claims.get("iat")
        if (
            isinstance(exp_raw, bool)
            or not isinstance(exp_raw, int | float)
            or isinstance(iat_raw, bool)
            or not isinstance(iat_raw, int | float)
        ):
            return None
        expires_at = int(exp_raw)

        aud_raw = claims.get("aud")
        resource = self._resolve_audience_resource(aud_raw)
        if resource is None:
            return None

        if "client_id" in claims and claims["client_id"] is not None:
            raw_client = claims["client_id"]
        elif "azp" in claims and claims["azp"] is not None:
            raw_client = claims["azp"]
        else:
            raw_client = sub
        if not isinstance(raw_client, str) or not raw_client.strip():
            return None
        client_id = raw_client.strip()

        scope_raw = claims.get("scope")
        if scope_raw is None:
            scopes: list[str] = []
        elif isinstance(scope_raw, str):
            scopes = scope_raw.split()
        else:
            return None

        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=scopes,
            expires_at=expires_at,
            resource=resource,
            subject=sub,
            claims={"iss": iss, "tenant_id": tenant_id},
        )

    def _resolve_audience_resource(self, aud_raw: object) -> str | None:
        if isinstance(aud_raw, str) and aud_raw.strip():
            return aud_raw
        if isinstance(aud_raw, list) and all(isinstance(item, str) for item in aud_raw):
            expected = self._config.resource_server_url.rstrip("/")
            for item in aud_raw:
                if item == self._config.resource_server_url or item.rstrip("/") == expected:
                    return item
        return None


def current_principal() -> AuthenticatedPrincipal:
    """Return the authenticated principal from the active MCP request context."""
    access_token = get_access_token()
    if (
        access_token is None
        or not isinstance(access_token.subject, str)
        or not access_token.subject.strip()
    ):
        raise MCPError(INVALID_REQUEST, "Unauthenticated")

    tenant_raw = (access_token.claims or {}).get("tenant_id")
    if not isinstance(tenant_raw, str) or not tenant_raw.strip():
        raise MCPError(INVALID_REQUEST, "Unauthenticated")

    return AuthenticatedPrincipal(
        subject=access_token.subject,
        client_id=access_token.client_id,
        tenant_id=tenant_raw,
        scopes=tuple(access_token.scopes),
    )
