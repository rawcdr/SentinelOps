"""Trusted server-side identity & RBAC verification for Phase 06 Remediation APIs.

Development Limitation Notice:
    For local development without an external enterprise IdP/OIDC provider,
    remediation principals are resolved strictly from server-side configuration
    (`Settings.remediation_auth_tokens` and/or HMAC-SHA256 tokens signed with
    `Settings.remediation_token_secret`). Client-supplied headers such as
    `X-Actor-Role` and request-body actor fields are NEVER trusted for
    authentication or privilege assignment.
"""

import base64
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, Literal

import httpx
from fastapi import Depends, Header, HTTPException, status

from app.config.settings import Settings, get_settings
from app.remediation.schemas import validate_human_actor

RemediationRole = Literal["viewer", "planner", "approver", "executor"]

PERM_READ = "remediation:read"
PERM_PLAN = "remediation:plan"
PERM_EVALUATE = "remediation:evaluate"
PERM_REQUEST_APPROVAL = "remediation:request_approval"
PERM_APPROVE = "remediation:approve"
PERM_REJECT = "remediation:reject"
PERM_EXECUTE = "remediation:execute"
PERM_ROLLBACK = "remediation:rollback"
PERM_CANCEL = "remediation:cancel"
PERM_RECOVERY_READ = "recovery:read"
PERM_RECOVERY_VERIFY = "recovery:verify"
PERM_RECOVERY_CANCEL = "recovery:cancel"

# Strictly separated least-privilege roles:
# - No single role holds both approval/rejection and execution/rollback permissions.
# - `viewer` is an authenticated read-only user with zero state-mutating permissions.
ROLE_PERMISSIONS: dict[RemediationRole, frozenset[str]] = {
    "viewer": frozenset({PERM_READ, PERM_RECOVERY_READ}),
    "planner": frozenset(
        {
            PERM_READ,
            PERM_PLAN,
            PERM_EVALUATE,
            PERM_REQUEST_APPROVAL,
            PERM_CANCEL,
            PERM_RECOVERY_READ,
            PERM_RECOVERY_VERIFY,
        }
    ),
    "approver": frozenset({PERM_READ, PERM_APPROVE, PERM_REJECT, PERM_CANCEL, PERM_RECOVERY_READ}),
    "executor": frozenset(
        {
            PERM_READ,
            PERM_PLAN,
            PERM_EVALUATE,
            PERM_REQUEST_APPROVAL,
            PERM_EXECUTE,
            PERM_ROLLBACK,
            PERM_CANCEL,
            PERM_RECOVERY_READ,
            PERM_RECOVERY_VERIFY,
            PERM_RECOVERY_CANCEL,
        }
    ),
}


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Server-verified identity and permissions for a remediation API caller."""

    actor_id: str
    role: RemediationRole
    permissions: frozenset[str]
    auth_source: Literal["remediation_token", "signed_bearer_token", "oidc_jwt"]


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    padding = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + padding)


def sign_remediation_token(
    *,
    actor_id: str,
    role: RemediationRole,
    secret: str,
    ttl_seconds: int = 900,
) -> str:
    """Issue a local-dev HMAC-SHA256 signed bearer token bound to server-side role & actor."""
    validated_actor = validate_human_actor(actor_id, "actor_id")
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unsupported remediation role '{role}'")
    if not secret or len(secret) < 12:
        raise ValueError("Signing secret must be at least 12 characters")
    payload = {
        "sub": validated_actor,
        "role": role,
        "exp": int(time.time()) + ttl_seconds,
        "iss": "sentinelops-local-remediation",
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"sr1.{payload_b64}.{_b64url_encode(sig)}"


def _verify_signed_bearer(token: str, secret: str) -> AuthenticatedPrincipal | None:
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "sr1":
        return None
    payload_b64, sig_b64 = parts[1], parts[2]
    expected_sig = _b64url_encode(
        hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None
    try:
        payload: dict[str, Any] = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        exp = int(payload["exp"])
        if exp <= int(time.time()):
            return None
        actor_id = validate_human_actor(str(payload["sub"]), "sub")
        role_raw = str(payload["role"]).strip().lower()
        if role_raw not in ROLE_PERMISSIONS:
            return None
        role: RemediationRole = role_raw  # type: ignore[assignment]
        return AuthenticatedPrincipal(
            actor_id=actor_id,
            role=role,
            permissions=ROLE_PERMISSIONS[role],
            auth_source="signed_bearer_token",
        )
    except Exception:
        return None


_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_JWKS_CACHE_LOCK = threading.Lock()
_JWKS_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}


def sign_jwt_hs256(
    *,
    sub: str,
    role: RemediationRole,
    secret: str,
    ttl_seconds: int = 900,
    iss: str | None = None,
    aud: str | None = None,
) -> str:
    """Create a compact RFC 7519 HS256 JWT bound to actor and server-defined role."""
    validated_actor = validate_human_actor(sub, "sub")
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unsupported remediation role '{role}'")
    if not secret or len(secret) < 12:
        raise ValueError("JWT secret must be at least 12 characters")
    now = int(time.time())
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    claims: dict[str, Any] = {"sub": validated_actor, "role": role, "iat": now, "exp": now + ttl_seconds}
    if iss:
        claims["iss"] = iss
    if aud:
        claims["aud"] = aud
    payload_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def _fetch_jwks(jwks_url: str, *, ttl_s: float = 300.0) -> list[dict[str, Any]]:
    now = time.monotonic()
    with _JWKS_CACHE_LOCK:
        cached = _JWKS_CACHE.get(jwks_url)
        if cached and cached[0] > now:
            return cached[1]
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.get(jwks_url)
            resp.raise_for_status()
            keys = resp.json().get("keys", [])
            if isinstance(keys, list):
                with _JWKS_CACHE_LOCK:
                    _JWKS_CACHE[jwks_url] = (now + ttl_s, keys)
                return keys
    except Exception:
        pass
    return []


def _verify_rs256_jwk(signing_input: bytes, signature: bytes, jwk: dict[str, Any]) -> bool:
    """Verify RS256 PKCS#1 v1.5 SHA-256 JWT signature against an RSA JWK using Python stdlib."""
    if jwk.get("kty") != "RSA" or "n" not in jwk or "e" not in jwk:
        return False
    try:
        n_bytes = _b64url_decode(str(jwk["n"]))
        e_bytes = _b64url_decode(str(jwk["e"]))
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")
        k = (n.bit_length() + 7) // 8
        if len(signature) != k or k < len(_SHA256_DIGEST_INFO_PREFIX) + 32 + 11:
            return False
        s_int = int.from_bytes(signature, "big")
        m_int = pow(s_int, e, n)
        em = m_int.to_bytes(k, "big")
        digest = hashlib.sha256(signing_input).digest()
        t_block = _SHA256_DIGEST_INFO_PREFIX + digest
        ps_len = k - len(t_block) - 3
        if ps_len < 8:
            return False
        expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t_block
        return hmac.compare_digest(em, expected_em)
    except Exception:
        return False


def _extract_jwt_role(claims: dict[str, Any], role_claim: str) -> RemediationRole | None:
    raw = claims.get(role_claim)
    if isinstance(raw, list):
        candidates = [str(r).strip().lower() for r in raw]
    elif raw is not None:
        candidates = [str(raw).strip().lower()]
    else:
        candidates = []
    # Match single highest-privilege validated role or exact match (never elevate across unknown roles)
    for role_name in candidates:
        if role_name in ROLE_PERMISSIONS:
            return role_name  # type: ignore[return-value]
    return None


def _verify_oidc_jwt(token: str, settings: Settings) -> AuthenticatedPrincipal | None:
    """Validate RFC 7519 HS256 / RS256 JWT bearer credentials cleanly against server settings."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        header: dict[str, Any] = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        claims: dict[str, Any] = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        signature = _b64url_decode(sig_b64)
    except Exception:
        return None

    alg = str(header.get("alg", "")).upper()
    sig_ok = False
    if alg == "HS256":
        secret = settings.jwt_hs256_secret or settings.remediation_token_secret
        if secret:
            expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
            sig_ok = hmac.compare_digest(signature, expected_sig)
    elif alg == "RS256":
        keys: list[dict[str, Any]] = []
        if settings.oidc_static_jwks and isinstance(settings.oidc_static_jwks.get("keys"), list):
            keys.extend(settings.oidc_static_jwks["keys"])
        if settings.oidc_jwks_url:
            keys.extend(_fetch_jwks(settings.oidc_jwks_url))
        kid = header.get("kid")
        for jwk in keys:
            if kid and jwk.get("kid") and str(jwk["kid"]) != str(kid):
                continue
            if _verify_rs256_jwk(signing_input, signature, jwk):
                sig_ok = True
                break
    if not sig_ok:
        return None

    now = int(time.time())
    try:
        if "exp" not in claims or int(claims["exp"]) <= now:
            return None
        if "nbf" in claims and int(claims["nbf"]) > now:
            return None
        if settings.oidc_issuer and claims.get("iss") != settings.oidc_issuer:
            return None
        if settings.oidc_audience:
            aud = claims.get("aud")
            aud_ok = aud == settings.oidc_audience or (isinstance(aud, list) and settings.oidc_audience in aud)
            if not aud_ok:
                return None
        actor_id = validate_human_actor(str(claims.get("sub", "")), "sub")
    except Exception:
        return None

    role = _extract_jwt_role(claims, settings.jwt_role_claim)
    if role is None:
        return None
    return AuthenticatedPrincipal(
        actor_id=actor_id,
        role=role,
        permissions=ROLE_PERMISSIONS[role],
        auth_source="oidc_jwt",
    )


def _extract_token(
    authorization: str | None,
    x_remediation_token: str | None,
) -> str | None:
    if x_remediation_token and x_remediation_token.strip():
        return x_remediation_token.strip()
    if authorization and authorization.lower().startswith("bearer "):
        tok = authorization[7:].strip()
        return tok if tok else None
    return None


def authenticate_remediation_actor(
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    x_remediation_token: Annotated[str | None, Header(alias="X-Remediation-Token")] = None,
) -> AuthenticatedPrincipal:
    """Authenticate caller strictly from server-side credentials (fail-closed)."""
    presented = _extract_token(authorization, x_remediation_token)
    if not presented:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing remediation authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_map = settings.remediation_auth_tokens or {}
    secret = settings.remediation_token_secret
    jwt_configured = bool(settings.jwt_hs256_secret or settings.oidc_jwks_url or settings.oidc_static_jwks or secret)
    if not token_map and not jwt_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Remediation auth is enabled but no server token store or JWT/OIDC verifier is configured.",
        )

    matched_entry: dict[str, str] | None = None
    for configured_token, identity in token_map.items():
        if hmac.compare_digest(presented, configured_token):
            matched_entry = identity

    if matched_entry is not None:
        raw_actor = str(matched_entry.get("actor_id", ""))
        raw_role = str(matched_entry.get("role", "")).strip().lower()
        try:
            actor_id = validate_human_actor(raw_actor, "actor_id")
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Configured actor identity rejected: {exc}",
            ) from exc
        if raw_role not in ROLE_PERMISSIONS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Configured role '{raw_role}' is not a valid remediation role.",
            )
        role: RemediationRole = raw_role  # type: ignore[assignment]
        return AuthenticatedPrincipal(
            actor_id=actor_id,
            role=role,
            permissions=ROLE_PERMISSIONS[role],
            auth_source="remediation_token",
        )

    if secret:
        signed_principal = _verify_signed_bearer(presented, secret)
        if signed_principal is not None:
            return signed_principal

    if jwt_configured:
        jwt_principal = _verify_oidc_jwt(presented, settings)
        if jwt_principal is not None:
            return jwt_principal

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired remediation credential.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_remediation_permission(permission: str) -> Callable[..., AuthenticatedPrincipal]:
    """Return a FastAPI dependency enforcing server-derived RBAC permission."""

    def _dependency(
        principal: Annotated[AuthenticatedPrincipal, Depends(authenticate_remediation_actor)],
    ) -> AuthenticatedPrincipal:
        if permission not in principal.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Actor '{principal.actor_id}' with server-verified role '{principal.role}' "
                    f"is not authorized for '{permission}'."
                ),
            )
        return principal

    return _dependency
