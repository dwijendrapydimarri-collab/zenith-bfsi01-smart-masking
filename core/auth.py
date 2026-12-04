"""Stdlib-only HS256 JWT creation and constant-time verification for RBAC."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from typing import Final, cast

from pydantic import BaseModel, ConfigDict, Field

from core.models import Role

ALLOWED_JWT_ROLES: Final[tuple[Role, ...]] = ("dba", "auditor", "analyst", "support")
_B64URL_SEGMENT_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]+$")


class AuthError(Exception):
    """Raised when Bearer token extraction or HS256 JWT verification fails."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "INVALID_TOKEN",
        status_code: int = 401,
    ) -> None:
        super().__init__(message)
        self.message: str = message
        self.code: str = code
        self.status_code: int = status_code


class JWTClaims(BaseModel):
    """Verified HS256 JWT claims payload."""

    model_config = ConfigDict(frozen=True)

    sub: str = Field(min_length=1)
    role: Role
    iat: int
    exp: int


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str, *, error_code: str = "MALFORMED_TOKEN") -> bytes:
    if not _B64URL_SEGMENT_RE.fullmatch(segment) or len(segment) % 4 == 1:
        raise AuthError("Malformed JWT segment", code=error_code)
    padded = segment + ("=" * (-len(segment) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise AuthError("Malformed JWT base64url encoding", code=error_code) from exc
    if _b64url_encode(decoded) != segment:
        raise AuthError("Malformed JWT base64url encoding", code=error_code)
    return decoded


def create_hs256_token(
    sub: str,
    role: Role,
    secret: str,
    ttl_seconds: int = 3600,
    now: int | None = None,
) -> str:
    """Create a signed HS256 JWT token using Python stdlib cryptography primitives."""
    if not isinstance(sub, str) or not sub.strip():
        raise ValueError("sub must be a non-empty string")
    clean_sub = sub.strip()

    if role not in ALLOWED_JWT_ROLES:
        raise ValueError(f"Unsupported JWT role: {role!r}")
    if not isinstance(secret, str) or secret == "":
        raise ValueError("secret must be a non-empty string")
    if type(ttl_seconds) is not int or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")
    if now is not None and type(now) is not int:
        raise ValueError("now must be an integer timestamp or None")

    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + ttl_seconds

    header_json = json.dumps(
        {"alg": "HS256", "typ": "JWT"},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    payload_json = json.dumps(
        {"sub": clean_sub, "role": role, "iat": issued_at, "exp": expires_at},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    header_b64 = _b64url_encode(header_json)
    payload_b64 = _b64url_encode(payload_json)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def verify_hs256_token(
    token: str,
    secret: str,
    now: int | None = None,
) -> JWTClaims:
    """Verify an HS256 JWT token in constant time and return typed JWTClaims."""
    if not isinstance(secret, str) or secret == "":
        raise AuthError("JWT secret is not configured", code="INVALID_SECRET")
    if not isinstance(token, str) or token.strip() == "":
        raise AuthError("Missing JWT token", code="MISSING_TOKEN")
    if now is not None and type(now) is not int:
        raise ValueError("now must be an integer timestamp or None")

    parts = token.split(".")
    if len(parts) != 3:
        raise AuthError("Malformed JWT token", code="MALFORMED_TOKEN")
    header_b64, payload_b64, sig_b64 = parts

    if not _B64URL_SEGMENT_RE.fullmatch(header_b64) or not _B64URL_SEGMENT_RE.fullmatch(
        payload_b64
    ):
        raise AuthError("Malformed JWT segment", code="MALFORMED_TOKEN")

    header_bytes = _b64url_decode(header_b64)
    try:
        header_obj = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthError("Malformed JWT header", code="MALFORMED_TOKEN") from exc
    if not isinstance(header_obj, dict):
        raise AuthError("Malformed JWT header", code="MALFORMED_TOKEN")

    if "crit" in header_obj:
        raise AuthError("Unsupported critical JWT header", code="UNSUPPORTED_HEADER")
    if header_obj.get("alg") != "HS256":
        raise AuthError(
            "Unsupported JWT algorithm; only HS256 is permitted",
            code="UNSUPPORTED_ALGORITHM",
        )
    if "typ" in header_obj:
        typ = header_obj["typ"]
        if not isinstance(typ, str) or typ.upper() != "JWT":
            raise AuthError("Invalid JWT typ header", code="MALFORMED_TOKEN")

    provided_sig = _b64url_decode(sig_b64)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(
        secret.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    if len(provided_sig) != 32 or not hmac.compare_digest(expected_sig, provided_sig):
        raise AuthError("Invalid JWT signature", code="INVALID_SIGNATURE")

    payload_bytes = _b64url_decode(payload_b64)
    try:
        payload_obj = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthError("Malformed JWT payload", code="MALFORMED_TOKEN") from exc
    if not isinstance(payload_obj, dict):
        raise AuthError("Malformed JWT payload", code="MALFORMED_TOKEN")

    sub = payload_obj.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise AuthError("Invalid JWT subject claim", code="INVALID_CLAIMS")

    role = payload_obj.get("role")
    if not isinstance(role, str) or role not in ALLOWED_JWT_ROLES:
        raise AuthError("Invalid JWT role claim", code="INVALID_ROLE")

    iat = payload_obj.get("iat")
    if type(iat) is not int or iat < 0:
        raise AuthError("Invalid JWT iat claim", code="INVALID_CLAIMS")

    exp = payload_obj.get("exp")
    if type(exp) is not int:
        raise AuthError("Invalid JWT exp claim", code="INVALID_CLAIMS")
    if exp < iat:
        raise AuthError("Invalid JWT exp/iat claims", code="INVALID_CLAIMS")

    current_ts = int(time.time()) if now is None else now
    if current_ts >= exp:
        raise AuthError("JWT token has expired", code="TOKEN_EXPIRED")

    if "nbf" in payload_obj:
        nbf = payload_obj["nbf"]
        if type(nbf) is not int:
            raise AuthError("Invalid JWT nbf claim", code="INVALID_CLAIMS")
        if current_ts < nbf:
            raise AuthError("JWT token not yet active", code="TOKEN_NOT_YET_VALID")

    return JWTClaims(sub=sub, role=cast(Role, role), iat=iat, exp=exp)


def extract_bearer_token(authorization: str | None) -> str:
    """Extract the raw JWT token from an HTTP Authorization Bearer header."""
    if authorization is None or not authorization.strip():
        raise AuthError("Missing Authorization header", code="MISSING_TOKEN")

    parts = authorization.strip().split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthError(
            "Authorization header must use Bearer <token> scheme",
            code="MALFORMED_TOKEN",
        )
    return parts[1].strip()
