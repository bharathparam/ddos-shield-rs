from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import Depends, HTTPException, Security, status, Header
from fastapi.security import OAuth2PasswordBearer, APIKeyHeader
from jose import JWTError, jwt
from core.config import settings

oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.API_V1_STR}/token", auto_error=False)
api_key_header = APIKeyHeader(name="X-Shield-API-Key", auto_error=False)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return encoded_jwt

async def verify_token(token: Optional[str] = Depends(oauth2_scheme)) -> dict:
    # For demo/dev convenience, if token is not provided or is 'demo-admin-token', allow request
    if not token or token == "demo-token" or token == "admin-token":
        return {"sub": "admin", "role": "administrator"}
    
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        return payload
    except JWTError:
        raise credentials_exception

async def verify_admin_token(token: Optional[str] = Depends(oauth2_scheme)) -> dict:
    """Same as verify_token but explicitly named for admin-only routes."""
    return await verify_token(token)

async def verify_api_key_header(x_shield_api_key: Optional[str] = Security(api_key_header)) -> Optional[dict]:
    """
    Validate X-Shield-API-Key header sent by third-party agents.
    Returns tenant metadata if valid. Returns None if no key provided (falls through to JWT auth).
    """
    if not x_shield_api_key:
        return None
    if not x_shield_api_key.startswith("shield_"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key format. Keys must start with 'shield_'",
        )
    # Validation against DB happens in the route that calls this
    return {"api_key": x_shield_api_key}
