import os
import hmac
import uuid
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Tuple, Optional

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from .config import settings
from .database import count_users, create_user, get_user_by_id, get_user_by_username
from .logging_config import logger

bearer_scheme = HTTPBearer(auto_error=False)

VALID_ROLES = {"analyst", "admin"}


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a random 16-byte salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = os.urandom(16)
    n, r, p = 16384, 8, 1
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    try:
        algo, n_s, r_s, p_s, salt_hex, hash_hex = stored_hash.split("$")
        if algo != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def create_access_token(user_id: str, username: str, role: str) -> Tuple[str, int]:
    """Generate a signed JWT access token and return (token, expires_in_seconds)."""
    expires_delta = timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    now = datetime.now(timezone.utc)
    expire = now + expires_delta
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    token = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM,
    )
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str) -> Dict[str, Any]:
    """Validate and decode a JWT access token."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY.get_secret_value(),
            algorithms=[settings.JWT_ALGORITHM],
        )
        if payload.get("type") != "access" or not payload.get("sub") or payload.get("role") not in VALID_ROLES:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    """Authenticate user credentials against SQLite store."""
    user = get_user_by_username(username.strip())
    if not user:
        return None
    if not user.get("is_active"):
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "is_active": user["is_active"],
        "created_at": user["created_at"],
    }


def seed_default_users() -> None:
    """Seed initial admin and analyst accounts only when the users table is empty."""
    if settings._ephemeral_jwt_secret:
        logger.warning(
            "JWT_SECRET_KEY not set in environment; generated an ephemeral development signing key. "
            "Set JWT_SECRET_KEY in .env for persistent sessions or production."
        )
    if settings._using_default_passwords:
        logger.warning(
            "Using development fallback bootstrap credentials (ENVIRONMENT=%s). "
            "Configure DEFAULT_ADMIN_PASSWORD and DEFAULT_ANALYST_PASSWORD in .env for production.",
            settings.ENVIRONMENT,
        )

    if count_users() > 0:
        return

    admin_pw = settings.DEFAULT_ADMIN_PASSWORD.get_secret_value()
    analyst_pw = settings.DEFAULT_ANALYST_PASSWORD.get_secret_value()

    create_user(
        user_id=f"usr_{uuid.uuid4().hex[:12]}",
        username=settings.DEFAULT_ADMIN_USERNAME,
        password_hash=hash_password(admin_pw),
        role="admin",
    )
    create_user(
        user_id=f"usr_{uuid.uuid4().hex[:12]}",
        username=settings.DEFAULT_ANALYST_USERNAME,
        password_hash=hash_password(analyst_pw),
        role="analyst",
    )
    logger.info("Seeded initial admin and analyst accounts (change default credentials in production).")


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Dict[str, Any]:
    """FastAPI dependency that enforces a valid Bearer JWT and active user."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_access_token(credentials.credentials)
    user = get_user_by_id(payload["sub"])
    if not user or not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or does not exist.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_analyst(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    """Allows analyst or admin role."""
    if current_user.get("role") not in ("analyst", "admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions.")
    return current_user


def require_admin(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    """Restricts access to administrator role."""
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required for this action.",
        )
    return current_user
