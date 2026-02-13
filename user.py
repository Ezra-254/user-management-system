# user_management.py
import os
import re
import logging
import json
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Annotated
from uuid import uuid4
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Depends, status, Request
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field, validator, ConfigDict
from sqlalchemy import Column, Integer, String, Boolean, DateTime, create_engine, func, text
from sqlalchemy.orm import sessionmaker, Session, declarative_base
from sqlalchemy.exc import IntegrityError
from passlib.context import CryptContext
from jose import JWTError, jwt
from jose.exceptions import ExpiredSignatureError
from dotenv import load_dotenv

# Rate limiting
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# Email service - IMPORTANT:
# If you get ImportError: cannot import name 'send_password_reset_email' from 'email_service'
# Solution:
# 1. Run:   pip uninstall email-service
# 2. Rename your file:   mv email_service.py email_utils.py
# 3. Change import below to:   from email_utils import ...
# from email_utils import send_password_reset_email, send_welcome_email
from email_service import send_password_reset_email, send_welcome_email  # ← fix this

# ────────────────────────────────────────────────
# Configuration
# ────────────────────────────────────────────────
load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://postgres:1234@localhost:5432/postgres")
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    raise ValueError("SECRET_KEY environment variable is required")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))
RESET_TOKEN_EXPIRE_HOURS = int(os.getenv("RESET_TOKEN_EXPIRE_HOURS", "1"))
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
MAX_LOGIN_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
ACCOUNT_LOCKOUT_MINUTES = int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))

logging.basicConfig(
    level=logging.INFO if ENVIRONMENT == "production" else logging.DEBUG,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    pool_size=20,
    max_overflow=10,
    pool_recycle=3600,
    echo=ENVIRONMENT == "development",
    future=True,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login", auto_error=False)

limiter = Limiter(key_func=get_remote_address)

# ────────────────────────────────────────────────
# Pydantic Models
# ────────────────────────────────────────────────

def validate_strong_password(v: str) -> str:
    if len(v) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if not re.search(r"[A-Z]", v):
        raise ValueError("Must contain at least one uppercase letter")
    if not re.search(r"[a-z]", v):
        raise ValueError("Must contain at least one lowercase letter")
    if not re.search(r"[0-9]", v):
        raise ValueError("Must contain at least one number")
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
        raise ValueError("Must contain at least one special character")
    return v


class UserCreate(BaseModel):
    email: EmailStr
    password: str
    role: str = Field(default="user", pattern="^(admin|user)$")

    _validate_password = validator("password", allow_reuse=True)(validate_strong_password)


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    role: Optional[str] = Field(None, pattern="^(admin|user)$")
    is_active: Optional[bool] = None


class UserResponse(BaseModel):
    id: int
    email: str
    role: str
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str
    role: str
    expires_in: int


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str

    _validate_new_password = validator("new_password", allow_reuse=True)(validate_strong_password)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str

    _validate_password = validator("new_password", allow_reuse=True)(validate_strong_password)


class ResetPasswordConfirm(BaseModel):
    message: str


class AuditLogCreate(BaseModel):
    user_id: int
    action: str
    resource: str
    resource_id: Optional[int] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None


# ────────────────────────────────────────────────
# Database Models
# ────────────────────────────────────────────────

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), default="user", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime, nullable=True)
    last_login_at = Column(DateTime, nullable=True)
    password_history = Column(String(1000), nullable=True)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True, nullable=False)
    token = Column(String(500), unique=True, index=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    is_revoked = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    created_by_ip = Column(String(50), nullable=True)
    user_agent = Column(String(255), nullable=True)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True, nullable=False)
    token = Column(String(36), unique=True, index=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    is_used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    created_by_ip = Column(String(50), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True, nullable=False)
    action = Column(String(100), nullable=False)
    resource = Column(String(100), nullable=False)
    resource_id = Column(Integer, nullable=True)
    ip_address = Column(String(50), nullable=True)
    user_agent = Column(String(255), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)


Base.metadata.create_all(bind=engine)

# ────────────────────────────────────────────────
# FastAPI App & Lifespan
# ────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("User Management System starting up...")
    create_default_admin()
    logger.info("User Management System started successfully")
    yield
    logger.info("User Management System shutting down...")


app = FastAPI(
    title="User Management System",
    description="Complete user authentication and management API",
    version="3.0.0",
    docs_url="/docs" if ENVIRONMENT != "production" else None,
    redoc_url="/redoc" if ENVIRONMENT != "production" else None,
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

allowed_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",")
if allowed_origins and allowed_origins[0]:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
        expose_headers=["Content-Disposition"],
        max_age=600,
    )

# ────────────────────────────────────────────────
# Helpers & Dependencies
# ────────────────────────────────────────────────

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_jwt(data: dict, expires_delta: timedelta, token_type: str) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + expires_delta
    to_encode.update({
        "exp": int(expire.timestamp()),
        "type": token_type,
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "jti": str(uuid4()),
    })
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def create_access_token(data: dict) -> str:
    return create_jwt(data, timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES), "access")


def create_refresh_token(data: dict, ip_address: str = None, user_agent: str = None) -> str:
    token_data = data.copy()
    if ip_address: token_data["ip"] = ip_address
    if user_agent: token_data["ua"] = user_agent[:50]
    return create_jwt(token_data, timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS), "refresh")


def create_reset_token(db: Session, user_id: int, ip_address: str = None) -> str:
    token = str(uuid4())
    expires_at = datetime.utcnow() + timedelta(hours=RESET_TOKEN_EXPIRE_HOURS)
    reset_token = PasswordResetToken(
        user_id=user_id,
        token=token,
        expires_at=expires_at,
        created_by_ip=ip_address,
    )
    db.add(reset_token)
    db.commit()
    db.refresh(reset_token)
    return token


def get_valid_reset_token(db: Session, token: str) -> Optional[PasswordResetToken]:
    return db.query(PasswordResetToken).filter(
        PasswordResetToken.token == token,
        PasswordResetToken.is_used == False,
        PasswordResetToken.expires_at > datetime.utcnow(),
    ).first()


def mark_reset_token_used(db: Session, reset_token: PasswordResetToken) -> None:
    reset_token.is_used = True
    db.commit()


def get_user_by_email(db: Session, email: str) -> Optional[User]:
    return db.query(User).filter(func.lower(User.email) == email.lower()).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    return db.query(User).filter(User.id == user_id).first()


def authenticate_user(db: Session, email: str, password: str, ip_address: str = None) -> Optional[User]:
    user = get_user_by_email(db, email)
    if not user:
        return None

    if user.locked_until and user.locked_until > datetime.utcnow():
        remaining = int((user.locked_until - datetime.utcnow()).total_seconds() / 60)
        raise HTTPException(401, f"Account locked. Try again in {remaining} minutes.")

    if not verify_password(password, user.password_hash) or not user.is_active:
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= MAX_LOGIN_ATTEMPTS:
            user.locked_until = datetime.utcnow() + timedelta(minutes=ACCOUNT_LOCKOUT_MINUTES)
        db.commit()
        return None

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = datetime.utcnow()
    db.commit()
    return user


def save_refresh_token(db: Session, user_id: int, token: str, ip_address: str = None, user_agent: str = None) -> None:
    expires_at = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    db_token = RefreshToken(
        user_id=user_id,
        token=token,
        expires_at=expires_at,
        created_by_ip=ip_address,
        user_agent=user_agent[:255] if user_agent else None,
    )
    db.add(db_token)
    db.commit()


def revoke_refresh_token(db: Session, token: str) -> None:
    db_token = db.query(RefreshToken).filter(RefreshToken.token == token).first()
    if db_token and not db_token.is_revoked:
        db_token.is_revoked = True
        db.commit()


def revoke_all_user_refresh_tokens(db: Session, user_id: int) -> None:
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user_id,
        RefreshToken.is_revoked == False
    ).update({"is_revoked": True})
    db.commit()


def is_refresh_token_valid(db: Session, token: str) -> bool:
    return db.query(RefreshToken).filter(
        RefreshToken.token == token,
        RefreshToken.is_revoked == False,
        RefreshToken.expires_at > datetime.utcnow(),
    ).first() is not None


def cleanup_expired_tokens(db: Session) -> None:
    db.query(RefreshToken).filter(RefreshToken.expires_at <= datetime.utcnow()).delete()
    week_ago = datetime.utcnow() - timedelta(days=7)
    db.query(PasswordResetToken).filter(PasswordResetToken.created_at <= week_ago).delete()
    db.commit()


def create_audit_log(db: Session, audit_data: AuditLogCreate) -> None:
    audit_log = AuditLog(**audit_data.dict())
    db.add(audit_log)
    db.commit()


def check_password_history(db: Session, user_id: int, new_password: str) -> bool:
    user = get_user_by_id(db, user_id)
    if not user or not user.password_history:
        return True
    try:
        history = json.loads(user.password_history)
        for old_hash in history[-5:]:
            if verify_password(new_password, old_hash):
                return False
    except:
        pass
    return True


def update_password_history(db: Session, user_id: int, new_password_hash: str) -> None:
    user = get_user_by_id(db, user_id)
    if not user:
        return
    try:
        history = json.loads(user.password_history) if user.password_history else []
        history.append(new_password_hash)
        if len(history) > 5:
            history = history[-5:]
        user.password_history = json.dumps(history)
        db.commit()
    except:
        user.password_history = json.dumps([new_password_hash])
        db.commit()


async def get_current_user(
    token: Annotated[Optional[str], Depends(oauth2_scheme)],
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not token:
        raise credentials_exception

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "access":
            raise credentials_exception

        user_id = int(payload.get("sub"))
        user = get_user_by_id(db, user_id)
        if not user or not user.is_active:
            raise credentials_exception

        return user

    except ExpiredSignatureError as e:
        current_time = int(datetime.now(timezone.utc).timestamp())
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"verify_exp": False})
            exp_time = payload.get("exp")
            logger.error(f"Token expired. Current time: {current_time}, Token exp: {exp_time}, Diff: {exp_time - current_time}s")
        except:
            pass
        raise HTTPException(status_code=401, detail="Token has expired")
    except JWTError:
        raise credentials_exception


async def require_admin(current_user: Annotated[User, Depends(get_current_user)]) -> User:
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return current_user


# ────────────────────────────────────────────────
# Endpoints
# ────────────────────────────────────────────────

@app.post("/register", response_model=UserResponse, status_code=201)
@limiter.limit("10/hour")
async def register(
    request: Request,
    user_data: UserCreate,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    if get_user_by_email(db, user_data.email):
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(
        email=user_data.email.lower(),
        password_hash=get_password_hash(user_data.password),
        role=user_data.role,
    )

    try:
        db.add(user)
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="Registration failed")

    update_password_history(db, user.id, user.password_hash)

    audit_data = AuditLogCreate(
        user_id=user.id,
        action="CREATE",
        resource="user",
        resource_id=user.id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    if ENVIRONMENT == "production":
        await send_welcome_email(user.email, user.role)

    logger.info(f"User registered: {user.email} ({user.role})")
    return user


@app.post("/login", response_model=Token)
@limiter.limit("5/minute")
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    user = authenticate_user(
        db,
        form_data.username,
        form_data.password,
        request.client.host
    )

    if not user:
        logger.warning(f"Failed login attempt: {form_data.username}")
        raise HTTPException(status_code=401, detail="Incorrect email or password")

    access_token = create_access_token({"sub": str(user.id), "role": user.role})
    refresh_token = create_refresh_token(
        {"sub": str(user.id)},
        request.client.host,
        request.headers.get("user-agent")
    )

    save_refresh_token(
        db,
        user.id,
        refresh_token,
        request.client.host,
        request.headers.get("user-agent")
    )

    audit_data = AuditLogCreate(
        user_id=user.id,
        action="LOGIN",
        resource="user",
        resource_id=user.id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    logger.info(f"Successful login: {user.email}")
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "role": user.role,
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


@app.post("/refresh", response_model=Token)
@limiter.limit("10/minute")
async def refresh(
    request: Request,
    token_req: RefreshTokenRequest,
    db: Session = Depends(get_db),
):
    try:
        payload = jwt.decode(token_req.refresh_token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "refresh":
            raise HTTPException(401, "Invalid token type")

        user_id = int(payload["sub"])
        if not is_refresh_token_valid(db, token_req.refresh_token):
            raise HTTPException(401, "Invalid or revoked refresh token")

        user = get_user_by_id(db, user_id)
        if not user or not user.is_active:
            raise HTTPException(401, "User not found or inactive")

        revoke_refresh_token(db, token_req.refresh_token)

        new_access = create_access_token({"sub": str(user.id), "role": user.role})
        new_refresh = create_refresh_token(
            {"sub": str(user.id)},
            request.client.host,
            request.headers.get("user-agent")
        )

        save_refresh_token(
            db,
            user.id,
            new_refresh,
            request.client.host,
            request.headers.get("user-agent")
        )

        audit_data = AuditLogCreate(
            user_id=user.id,
            action="REFRESH_TOKEN",
            resource="user",
            resource_id=user.id,
            ip_address=request.client.host,
            user_agent=request.headers.get("user-agent")
        )
        create_audit_log(db, audit_data)

        return {
            "access_token": new_access,
            "refresh_token": new_refresh,
            "token_type": "bearer",
            "role": user.role,
            "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        }

    except ExpiredSignatureError:
        raise HTTPException(401, "Refresh token expired")
    except JWTError:
        raise HTTPException(401, "Invalid refresh token")


@app.post("/logout")
@limiter.limit("30/minute")
async def logout(
    request: Request,
    token_req: RefreshTokenRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Session = Depends(get_db),
):
    db_token = db.query(RefreshToken).filter(RefreshToken.token == token_req.refresh_token).first()
    if not db_token:
        raise HTTPException(404, "Refresh token not found")

    if db_token.user_id != current_user.id:
        raise HTTPException(403, "Cannot revoke another user's token")

    revoke_refresh_token(db, token_req.refresh_token)

    audit_data = AuditLogCreate(
        user_id=current_user.id,
        action="LOGOUT",
        resource="user",
        resource_id=current_user.id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    return {"message": "Logged out successfully"}


@app.post("/logout-all")
@limiter.limit("10/minute")
async def logout_all(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Session = Depends(get_db),
):
    revoke_all_user_refresh_tokens(db, current_user.id)

    audit_data = AuditLogCreate(
        user_id=current_user.id,
        action="LOGOUT_ALL",
        resource="user",
        resource_id=current_user.id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    return {"message": "Logged out from all devices"}


@app.get("/me", response_model=UserResponse)
async def get_me(current_user: Annotated[User, Depends(get_current_user)]):
    return current_user


@app.put("/me/password")
@limiter.limit("5/hour")
async def change_password(
    request: Request,
    data: PasswordChange,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Session = Depends(get_db),
):
    if not verify_password(data.current_password, current_user.password_hash):
        raise HTTPException(400, "Current password incorrect")

    if not check_password_history(db, current_user.id, data.new_password):
        raise HTTPException(400, "Password has been used recently. Choose a different one.")

    new_hash = get_password_hash(data.new_password)
    current_user.password_hash = new_hash
    current_user.updated_at = datetime.utcnow()

    update_password_history(db, current_user.id, new_hash)
    revoke_all_user_refresh_tokens(db, current_user.id)

    audit_data = AuditLogCreate(
        user_id=current_user.id,
        action="PASSWORD_CHANGE",
        resource="user",
        resource_id=current_user.id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    db.commit()
    return {"message": "Password updated successfully. Please login again."}


@app.post("/forgot-password", status_code=200)
@limiter.limit("3/hour")
async def forgot_password(
    request: Request,
    reset_request: ForgotPasswordRequest,
    db: Session = Depends(get_db),
):
    user = get_user_by_email(db, reset_request.email)

    response = {"message": "If the email exists, a reset link has been sent."}

    if user:
        recent = db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.created_at > datetime.utcnow() - timedelta(hours=1)
        ).count()

        if recent >= 3:
            raise HTTPException(429, "Too many reset attempts. Try again later.")

        token = create_reset_token(db, user.id, request.client.host)

        if ENVIRONMENT == "production":
            reset_link = f"https://yourdomain.com/reset-password?token={token}"
            await send_password_reset_email(user.email, reset_link)
        else:
            reset_url = f"http://localhost:8000/reset-password?token={token}"
            response["debug_token"] = token
            response["debug_url"] = reset_url

        audit_data = AuditLogCreate(
            user_id=user.id,
            action="PASSWORD_RESET_REQUEST",
            resource="user",
            resource_id=user.id,
            ip_address=request.client.host,
            user_agent=request.headers.get("user-agent")
        )
        create_audit_log(db, audit_data)

    return response


@app.post("/reset-password", response_model=ResetPasswordConfirm)
@limiter.limit("5/hour")
async def reset_password(
    request: Request,
    reset_request: ResetPasswordRequest,
    db: Session = Depends(get_db),
):
    reset_token = get_valid_reset_token(db, reset_request.token)
    if not reset_token:
        raise HTTPException(400, "Invalid, expired, or already used reset token")

    user = get_user_by_id(db, reset_token.user_id)
    if not user:
        raise HTTPException(404, "User not found")

    if not check_password_history(db, user.id, reset_request.new_password):
        raise HTTPException(400, "Password has been used recently. Choose a different one.")

    new_hash = get_password_hash(reset_request.new_password)
    user.password_hash = new_hash
    user.updated_at = datetime.utcnow()

    update_password_history(db, user.id, new_hash)
    mark_reset_token_used(db, reset_token)
    revoke_all_user_refresh_tokens(db, user.id)

    audit_data = AuditLogCreate(
        user_id=user.id,
        action="PASSWORD_RESET",
        resource="user",
        resource_id=user.id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    db.commit()
    return {"message": "Password has been reset successfully. Please login."}


# ────────────────────────────────────────────────
# Admin Endpoints
# ────────────────────────────────────────────────

@app.get("/admin/users", response_model=List[UserResponse])
@limiter.limit("30/minute")
async def list_users(
    request: Request,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    return db.query(User).offset(skip).limit(limit).all()


@app.get("/admin/users/{user_id}", response_model=UserResponse)
@limiter.limit("30/minute")
async def get_user(
    request: Request,
    user_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    user = get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    return user


@app.put("/admin/users/{user_id}", response_model=UserResponse)
@limiter.limit("30/minute")
async def update_user(
    request: Request,
    user_id: int,
    data: UserUpdate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    user = get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    if data.email and data.email.lower() != user.email:
        if get_user_by_email(db, data.email):
            raise HTTPException(400, "Email already taken")
        user.email = data.email.lower()

    if data.role is not None:
        user.role = data.role

    if data.is_active is not None:
        user.is_active = data.is_active
        if not data.is_active:
            revoke_all_user_refresh_tokens(db, user.id)

    user.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(user)

    audit_data = AuditLogCreate(
        user_id=admin_user.id,
        action="ADMIN_UPDATE",
        resource="user",
        resource_id=user_id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    return user


@app.delete("/admin/users/{user_id}")
@limiter.limit("30/minute")
async def delete_user(
    request: Request,
    user_id: int,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    if user_id == admin_user.id:
        raise HTTPException(400, "Cannot delete your own account")

    user = get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    db.query(RefreshToken).filter(RefreshToken.user_id == user_id).delete()
    db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user_id).delete()
    db.query(AuditLog).filter(AuditLog.user_id == user_id).delete()

    db.delete(user)
    db.commit()

    audit_data = AuditLogCreate(
        user_id=admin_user.id,
        action="ADMIN_DELETE",
        resource="user",
        resource_id=user_id,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    create_audit_log(db, audit_data)

    return {"message": "User deleted successfully"}


@app.get("/admin/audit-logs")
@limiter.limit("30/minute")
async def get_audit_logs(
    request: Request,
    user_id: Optional[int] = None,
    action: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    query = db.query(AuditLog)
    if user_id:
        query = query.filter(AuditLog.user_id == user_id)
    if action:
        query = query.filter(AuditLog.action == action)
    return query.order_by(AuditLog.timestamp.desc()).offset(skip).limit(limit).all()


# ────────────────────────────────────────────────
# Utility Endpoints
# ────────────────────────────────────────────────

@app.get("/health")
async def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        cleanup_expired_tokens(db)
        return {
            "status": "healthy",
            "database": "connected",
            "environment": ENVIRONMENT,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        raise HTTPException(503, f"Service unhealthy: {str(e)}")


@app.get("/")
async def root():
    return {
        "message": "User Management System API",
        "version": "3.0.0",
        "environment": ENVIRONMENT,
        "docs": "/docs" if ENVIRONMENT != "production" else "Disabled",
        "health": "/health"
    }


# ────────────────────────────────────────────────
# Startup - Default Admin
# ────────────────────────────────────────────────

def create_default_admin():
    db = SessionLocal()
    try:
        admin_email = os.getenv("DEFAULT_ADMIN_EMAIL", "admin@example.com")
        admin_pw = os.getenv("DEFAULT_ADMIN_PASSWORD")

        if not admin_pw:
            logger.warning("No DEFAULT_ADMIN_PASSWORD set — skipping admin creation")
            return

        if not get_user_by_email(db, admin_email):
            user = User(
                email=admin_email.lower(),
                password_hash=get_password_hash(admin_pw),
                role="admin",
            )
            db.add(user)
            db.commit()
            update_password_history(db, user.id, user.password_hash)
            logger.info(f"Default admin created: {admin_email}")
        else:
            logger.info(f"Admin already exists: {admin_email}")
    except Exception as e:
        logger.error(f"Failed to create default admin: {e}")
    finally:
        db.close()