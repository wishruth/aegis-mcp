import os
from dataclasses import dataclass
from typing import Literal

import jwt

Role = Literal["support_agent", "eng_lead", "finance_admin"]
VALID_ROLES: set[str] = {"support_agent", "eng_lead", "finance_admin"}

JWT_SECRET = os.getenv("AEGIS_JWT_SECRET", "dev-insecure-secret-change-in-prod")
JWT_ALG = "HS256"

class AuthError(Exception):
    """Raised when a JWT is missing, invalid, expired, or has an unknown role."""

@dataclass(frozen=True)
class CallerContext:
    user_id: str
    role: Role
    region: str

def verify_jwt(token: str) -> CallerContext:
    """Verify a signed JWT and return an immutable CallerContext."""
    if not token:
        raise AuthError("Missing authentication token.")
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.ExpiredSignatureError as exc:
        raise AuthError("Token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthError(f"Invalid Token: {exc}") from exc

    role = payload.get("role")
    sub = payload.get("sub")
    region = payload.get("region")

    if role not in VALID_ROLES or not isinstance(sub, str) or not isinstance(region, str):
        raise AuthError("Token claims are malformed or unauthorized.")

    return CallerContext(user_id = sub, role=role, region=region)

    