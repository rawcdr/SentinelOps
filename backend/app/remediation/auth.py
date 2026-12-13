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
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, Literal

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
    auth_source: Literal["remediation_token", "signed_bearer_token"]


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
    if not token_map and not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Remediation authentication is enabled but no server token store or signing secret is configured.",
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
