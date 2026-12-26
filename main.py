from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import uuid
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, String, UniqueConstraint, create_engine, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, selectinload, sessionmaker

APP_ROOT = Path(__file__).resolve().parent
FRONTEND = APP_ROOT / "app" / "index.html"
CONSOLE_FRONTEND = APP_ROOT / "console" / "index.html"
CONSOLE_LOGO = APP_ROOT / "console" / "crypt-logo.svg"
APP_ENV = os.getenv("APP_ENV", "development").lower()
DATABASE_URL = (os.getenv("CRYPT_DATABASE_URL") or os.getenv("DATABASE_URL") or "sqlite:///./crypt_enterprise.db").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
JWT_SECRET = os.getenv("CRYPT_JWT_SECRET", "local-development-only-change-before-deploy")
JWT_ISSUER = os.getenv("CRYPT_ISSUER", "https://crypt-enterprise.onrender.com").rstrip("/")
JWT_ALGORITHM = "HS256"
COOKIE_NAME = "crypt_session"
COOKIE_SECURE = os.getenv("CRYPT_COOKIE_SECURE", "true" if APP_ENV == "production" else "false").lower() == "true"
COOKIE_DOMAIN = os.getenv("CRYPT_COOKIE_DOMAIN") or None
OTP_PEPPER = os.getenv("CRYPT_OTP_PEPPER", JWT_SECRET)
ACCESS_MINUTES = int(os.getenv("CRYPT_ACCESS_TOKEN_MINUTES", "60"))
LINK_MINUTES = int(os.getenv("CRYPT_LINK_CODE_MINUTES", "10"))
TEMPORARY_EMAIL_OTP = "1969"  # À retirer lorsque l’envoi réel des e-mails sera configuré.

if APP_ENV == "production":
    if DATABASE_URL.startswith("sqlite") or not (os.getenv("CRYPT_DATABASE_URL") or os.getenv("DATABASE_URL")):
        raise RuntimeError("Set CRYPT_DATABASE_URL to a persistent PostgreSQL database in production.")
    if JWT_SECRET == "local-development-only-change-before-deploy" or len(JWT_SECRET) < 32:
        raise RuntimeError("CRYPT_JWT_SECRET must be a random secret of at least 32 characters in production.")
    if not os.getenv("CRYPT_ADMIN_TOKEN") or len(os.getenv("CRYPT_ADMIN_TOKEN", "")) < 32:
        raise RuntimeError("CRYPT_ADMIN_TOKEN must be configured (at least 32 characters) in production.")
    if not os.getenv("CRYPT_ISSUER", "").startswith("https://"):
        raise RuntimeError("Set CRYPT_ISSUER to the final HTTPS public URL of CRYPT Enterprise.")
    if os.getenv("CRYPT_OTP_PEPPER", "") == "" or len(os.getenv("CRYPT_OTP_PEPPER", "")) < 32:
        raise RuntimeError("CRYPT_OTP_PEPPER must be a separate random secret of at least 32 characters.")

engine_args: dict[str, Any] = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    engine_args["connect_args"] = {"check_same_thread": False}
engine = create_engine(DATABASE_URL, **engine_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
password_hasher = PasswordHasher()


class Base(DeclarativeBase):
    pass


class CryptAccount(Base):
    __tablename__ = "crypt_accounts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    crypt_id: Mapped[str] = mapped_column(String(19), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    phone: Mapped[str | None] = mapped_column(String(32), unique=True, nullable=True, index=True)
    legacy_think_id: Mapped[str | None] = mapped_column(String(32), unique=True, nullable=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    country: Mapped[str] = mapped_column(String(80), nullable=False, default="RDC")
    preferred_currency: Mapped[str] = mapped_column(String(3), nullable=False, default="CDF")
    email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    phone_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    linked_accounts: Mapped[list["LinkedAppAccount"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class AppClient(Base):
    __tablename__ = "crypt_app_clients"

    client_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    secret_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    confidential: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    redirect_uris: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    allow_auto_provision: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class LinkChallenge(Base):
    __tablename__ = "crypt_link_challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    client_id: Mapped[str] = mapped_column(ForeignKey("crypt_app_clients.client_id", ondelete="CASCADE"), nullable=False, index=True)
    external_account_id: Mapped[str] = mapped_column(String(160), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    external_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class LinkedAppAccount(Base):
    __tablename__ = "crypt_linked_accounts"
    __table_args__ = (UniqueConstraint("client_id", "external_account_id", name="uq_crypt_app_local_account"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    crypt_account_id: Mapped[str] = mapped_column(ForeignKey("crypt_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("crypt_app_clients.client_id", ondelete="RESTRICT"), nullable=False, index=True)
    external_account_id: Mapped[str] = mapped_column(String(160), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    external_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    owner: Mapped[CryptAccount] = relationship(back_populates="linked_accounts")


class EmailChallenge(Base):
    __tablename__ = "crypt_email_challenges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    account_id: Mapped[str] = mapped_column(ForeignKey("crypt_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attempts: Mapped[int] = mapped_column(nullable=False, default=0)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class OAuthCode(Base):
    __tablename__ = "crypt_oauth_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("crypt_accounts.id", ondelete="CASCADE"), nullable=False)
    client_id: Mapped[str] = mapped_column(ForeignKey("crypt_app_clients.client_id", ondelete="CASCADE"), nullable=False)
    redirect_uri: Mapped[str] = mapped_column(String(1000), nullable=False)
    state: Mapped[str] = mapped_column(String(300), nullable=False)
    nonce: Mapped[str] = mapped_column(String(300), nullable=False)
    code_challenge: Mapped[str] = mapped_column(String(128), nullable=False)
    scopes: Mapped[str] = mapped_column(String(300), nullable=False, default="openid profile email crypt_id")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RegisterInput(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=320)
    phone: str = Field(min_length=8, max_length=32)
    password: str = Field(min_length=10, max_length=128)
    country: str = Field(default="RDC", min_length=2, max_length=80)
    preferred_currency: str = Field(default="CDF", min_length=3, max_length=3)


class LoginInput(BaseModel):
    identifier: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class VerifyEmailInput(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    code: str = Field(min_length=4, max_length=4)


class ClaimLinkInput(BaseModel):
    code: str = Field(min_length=6, max_length=10)


class LinkChallengeInput(BaseModel):
    external_account_id: str = Field(min_length=1, max_length=160)
    display_name: str | None = Field(default=None, max_length=120)
    external_email: str | None = Field(default=None, max_length=320)


class AppCreateInput(BaseModel):
    client_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,79}$")
    name: str = Field(min_length=2, max_length=120)
    redirect_uris: list[str] = Field(default_factory=list, max_length=30)
    confidential: bool = True
    allow_auto_provision: bool = False


class AutoLinkInput(BaseModel):
    crypt_id: str = Field(pattern=r"^INK_[A-Z0-9]{15}$")
    external_account_id: str = Field(min_length=1, max_length=160)
    display_name: str | None = Field(default=None, max_length=120)
    external_email: str | None = Field(default=None, max_length=320)


class OAuthTokenInput(BaseModel):
    grant_type: str = "authorization_code"
    code: str
    client_id: str
    redirect_uri: str
    code_verifier: str = Field(min_length=43, max_length=128)
    client_secret: str | None = None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def is_expired(value: datetime) -> bool:
    # SQLite drops timezone metadata for DateTime columns; normalize it before comparison.
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value < utcnow()


def normalise_email(value: str) -> str:
    v = value.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", v):
        raise HTTPException(status_code=422, detail="Adresse e-mail invalide.")
    return v


def normalise_phone(value: str) -> str:
    raw = value.strip()
    cleaned = re.sub(r"[\s().-]", "", raw)
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    if not re.fullmatch(r"\+?[1-9]\d{7,14}", cleaned):
        raise HTTPException(status_code=422, detail="Numéro invalide. Utilisez le format international, par exemple +243...")
    return cleaned if cleaned.startswith("+") else "+" + cleaned


def new_crypt_id(db: Session) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    for _ in range(40):
        candidate = "INK_" + "".join(secrets.choice(alphabet) for _ in range(15))
        if db.scalar(select(CryptAccount.id).where(CryptAccount.crypt_id == candidate)) is None:
            return candidate
    raise HTTPException(status_code=503, detail="Impossible de générer un identifiant CRYPT pour le moment.")


def hash_code(code: str) -> str:
    return hmac.new(OTP_PEPPER.encode(), code.encode(), hashlib.sha256).hexdigest()


def public_account(account: CryptAccount) -> dict[str, Any]:
    return {
        "crypt_id": account.crypt_id,
        "full_name": account.full_name,
        "email": account.email,
        "phone": account.phone,
        "country": account.country,
        "preferred_currency": account.preferred_currency,
        "email_verified": account.email_verified,
        "phone_verified": account.phone_verified,
        "created_at": account.created_at.isoformat(),
    }


def issue_token(account: CryptAccount, *, audience: str = "crypt-enterprise", token_type: str = "session", extra: dict | None = None, subject: str | None = None) -> str:
    now = utcnow()
    claims = {
        "iss": JWT_ISSUER,
        "sub": subject or account.id,
        "account_id": account.id,
        "crypt_id": account.crypt_id,
        "aud": audience,
        "typ": token_type,
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_MINUTES),
    }
    if extra:
        claims.update(extra)
    return jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)


def verify_token(token: str, *, audience: str | None = None) -> dict:
    try:
        options = {"verify_aud": bool(audience)}
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM], issuer=JWT_ISSUER, audience=audience, options=options)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Session invalide ou expirée.") from None


def send_verification_email(email: str, code: str) -> bool:
    host = os.getenv("CRYPT_SMTP_HOST", "").strip()
    sender = os.getenv("CRYPT_SMTP_FROM", "").strip()
    if not host or not sender:
        return False
    port = int(os.getenv("CRYPT_SMTP_PORT", "587"))
    username = os.getenv("CRYPT_SMTP_USER", "")
    password = os.getenv("CRYPT_SMTP_PASSWORD", "")
    message = EmailMessage()
    message["Subject"] = "Votre code de vérification CRYPT"
    message["From"] = sender
    message["To"] = email
    message.set_content(f"Votre code de vérification CRYPT est : {code}\nIl expire dans 15 minutes. Ne le partagez avec personne.")
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as smtp:
            if username:
                smtp.login(username, password)
            smtp.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.starttls()
            if username:
                smtp.login(username, password)
            smtp.send_message(message)
    return True


def create_email_challenge(db: Session, account: CryptAccount) -> tuple[str, bool]:
    # Mode transitoire : le code universel remplace temporairement l’envoi SMTP.
    # Le défi reste limité à 15 minutes et à 5 tentatives, comme le flux normal.
    code = TEMPORARY_EMAIL_OTP
    challenge = EmailChallenge(account_id=account.id, code_hash=hash_code(code), expires_at=utcnow() + timedelta(minutes=15))
    db.add(challenge)
    db.commit()
    return code, False


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        COOKIE_NAME, token, max_age=ACCESS_MINUTES * 60, httponly=True,
        secure=COOKIE_SECURE, samesite="lax", path="/", domain=COOKIE_DOMAIN,
    )


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_account(request: Request, db: Session = Depends(get_db)) -> CryptAccount:
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else request.cookies.get(COOKIE_NAME, "")
    if not token:
        raise HTTPException(status_code=401, detail="Connexion CRYPT requise.")
    payload = verify_token(token, audience="crypt-enterprise")
    account = db.get(CryptAccount, payload.get("account_id"))
    if not account or not account.is_active:
        raise HTTPException(status_code=401, detail="Compte CRYPT indisponible.")
    return account


def require_admin(token: str | None = Header(default=None, alias="X-CRYPT-ADMIN-TOKEN")) -> None:
    expected = os.getenv("CRYPT_ADMIN_TOKEN", "")
    if not expected or not token or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=403, detail="Accès administrateur CRYPT refusé.")


def get_app_client(db: Session, client_id: str, secret: str) -> AppClient:
    client = db.get(AppClient, client_id)
    if not client or not client.is_active:
        raise HTTPException(status_code=401, detail="Application CRYPT inconnue ou désactivée.")
    try:
        password_hasher.verify(client.secret_hash, secret)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        raise HTTPException(status_code=401, detail="Secret d’application invalide.") from None
    return client


def add_query(url: str, values: dict[str, str]) -> str:
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(values)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield
    engine.dispose()


app = FastAPI(
    title="CRYPT Enterprise Identity",
    version="1.0.0",
    description="Service central d'identité et de liaison des comptes CRYPT",
    lifespan=lifespan,
)

allowed_origins = [item.strip() for item in os.getenv("CRYPT_ALLOWED_ORIGINS", "").split(",") if item.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CRYPT-APP-ID", "X-CRYPT-APP-SECRET", "X-CRYPT-ADMIN-TOKEN"],
)


@app.get("/", include_in_schema=False)
def home():
    if not FRONTEND.is_file():
        raise HTTPException(status_code=503, detail="Interface CRYPT indisponible.")
    return FileResponse(FRONTEND, media_type="text/html")


@app.get("/console", include_in_schema=False)
@app.get("/console/", include_in_schema=False)
def crypt_command_center():
    """Sert la console administrateur depuis la même origine HTTPS que le portail CRYPT."""
    if not CONSOLE_FRONTEND.is_file():
        raise HTTPException(status_code=503, detail="Console CRYPT indisponible.")
    return FileResponse(
        CONSOLE_FRONTEND,
        media_type="text/html",
        headers={
            "Cache-Control": "no-store, private, max-age=0",
            "Pragma": "no-cache",
            "X-Robots-Tag": "noindex, nofollow",
        },
    )


@app.get("/console/crypt-logo.svg", include_in_schema=False)
def crypt_command_center_logo():
    if not CONSOLE_LOGO.is_file():
        raise HTTPException(status_code=404, detail="Logo CRYPT indisponible.")
    return FileResponse(
        CONSOLE_LOGO,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/api/wake", include_in_schema=False)
def wake():
    # Liveness ping only; do not touch PostgreSQL or business data.
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@app.get("/api/health")
def health():
    try:
        with engine.connect() as conn:
            conn.exec_driver_sql("SELECT 1")
        return {"status": "ok", "service": "crypt-enterprise", "database": "connected", "email_verification": "temporary_code"}
    except Exception:
        raise HTTPException(status_code=503, detail="Base de données indisponible.") from None


@app.post("/api/v1/auth/register", status_code=201)
def register(data: RegisterInput, db: Session = Depends(get_db)):
    email = normalise_email(data.email)
    phone = normalise_phone(data.phone)
    currency = data.preferred_currency.strip().upper()
    if not re.fullmatch(r"[A-Z]{3}", currency):
        raise HTTPException(status_code=422, detail="Code devise invalide.")
    if db.scalar(select(CryptAccount.id).where(CryptAccount.email == email)):
        raise HTTPException(status_code=409, detail="Un compte CRYPT utilise déjà cette adresse e-mail.")
    if db.scalar(select(CryptAccount.id).where(CryptAccount.phone == phone)):
        raise HTTPException(status_code=409, detail="Un compte CRYPT utilise déjà ce numéro de téléphone.")
    account = CryptAccount(
        crypt_id=new_crypt_id(db), full_name=data.full_name.strip(), email=email,
        phone=phone, password_hash=password_hasher.hash(data.password),
        country=data.country.strip(), preferred_currency=currency,
    )
    db.add(account)
    try:
        db.commit()
        db.refresh(account)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Adresse e-mail ou téléphone déjà utilisé.") from None
    code, sent = create_email_challenge(db, account)
    result = {
        "account": public_account(account),
        "email_verification_required": True,
        "verification_email_sent": sent,
        "verification_mode": "temporary_code",
        "message": "Compte CRYPT créé. Utilisez le code temporaire 1969 pour activer le compte.",
    }
    return result


@app.post("/api/v1/auth/resend-verification")
def resend_verification(data: dict, db: Session = Depends(get_db)):
    email = normalise_email(str(data.get("email", "")))
    account = db.scalar(select(CryptAccount).where(CryptAccount.email == email))
    if not account:
        # Do not reveal whether an account exists.
        return {"message": "Si le compte existe et n'est pas vérifié, un nouveau code sera envoyé."}
    if account.email_verified:
        return {"message": "Adresse e-mail déjà vérifiée."}
    create_email_challenge(db, account)
    return {
        "message": "Code temporaire renouvelé. Utilisez 1969 pour activer votre compte.",
        "verification_email_sent": False,
        "verification_mode": "temporary_code",
    }


@app.post("/api/v1/auth/verify-email")
def verify_email(data: VerifyEmailInput, db: Session = Depends(get_db)):
    email = normalise_email(data.email)
    account = db.scalar(select(CryptAccount).where(CryptAccount.email == email))
    if not account:
        raise HTTPException(status_code=400, detail="Code invalide ou expiré.")
    challenge = db.scalar(select(EmailChallenge).where(
        EmailChallenge.account_id == account.id, EmailChallenge.consumed_at.is_(None)
    ).order_by(EmailChallenge.created_at.desc()))
    if not challenge or is_expired(challenge.expires_at) or challenge.attempts >= 5:
        raise HTTPException(status_code=400, detail="Code invalide ou expiré.")
    challenge.attempts += 1
    if not hmac.compare_digest(challenge.code_hash, hash_code(data.code)):
        db.commit()
        raise HTTPException(status_code=400, detail="Code invalide ou expiré.")
    challenge.consumed_at = utcnow()
    account.email_verified = True
    db.commit()
    return {"message": "Adresse e-mail vérifiée. Votre compte CRYPT est actif.", "account": public_account(account)}


@app.post("/api/v1/auth/login")
def login(data: LoginInput, response: Response, db: Session = Depends(get_db)):
    ident = data.identifier.strip()
    account = None
    if re.fullmatch(r"(?i)INK_[A-Z0-9]{15}", ident):
        account = db.scalar(select(CryptAccount).where(CryptAccount.crypt_id == ident.upper()))
    elif "@" in ident:
        account = db.scalar(select(CryptAccount).where(CryptAccount.email == ident.lower()))
    else:
        try:
            phone = normalise_phone(ident)
            account = db.scalar(select(CryptAccount).where(CryptAccount.phone == phone))
        except HTTPException:
            account = None
        # Phone sign-in is enabled only after the SMS verification flow marks it verified.
        if account and not account.phone_verified:
            account = None
    try:
        valid = bool(account and password_hasher.verify(account.password_hash, data.password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        valid = False
    if not valid or not account or not account.is_active:
        raise HTTPException(status_code=401, detail="Identifiant ou mot de passe incorrect.")
    if not account.email_verified:
        raise HTTPException(status_code=403, detail="Vérifiez d’abord votre adresse e-mail.")
    set_session_cookie(response, issue_token(account))
    return {"account": public_account(account), "message": "Connexion réussie."}


@app.post("/api/v1/auth/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/", domain=COOKIE_DOMAIN)
    return {"message": "Déconnexion effectuée."}


@app.get("/api/v1/me")
def me(account: CryptAccount = Depends(get_current_account)):
    return {"account": public_account(account)}


@app.get("/api/v1/apps")
def list_apps(db: Session = Depends(get_db)):
    clients = db.scalars(select(AppClient).where(AppClient.is_active.is_(True)).order_by(AppClient.name)).all()
    return {"apps": [{"client_id": c.client_id, "name": c.name, "allow_auto_provision": c.allow_auto_provision} for c in clients]}


@app.get("/api/v1/links")
def list_links(account: CryptAccount = Depends(get_current_account), db: Session = Depends(get_db)):
    rows = db.scalars(select(LinkedAppAccount).where(LinkedAppAccount.crypt_account_id == account.id).order_by(LinkedAppAccount.created_at.desc())).all()
    apps = {c.client_id: c for c in db.scalars(select(AppClient)).all()}
    return {"links": [{
        "id": row.id, "client_id": row.client_id,
        "app_name": apps[row.client_id].name if row.client_id in apps else row.client_id,
        "external_account_id": row.external_account_id,
        "display_name": row.display_name, "external_email": row.external_email,
        "verified_at": row.verified_at.isoformat(),
    } for row in rows]}


@app.post("/api/v1/links/claim")
def claim_link(data: ClaimLinkInput, account: CryptAccount = Depends(get_current_account), db: Session = Depends(get_db)):
    code_hash = hash_code(data.code.strip().upper())
    challenge = db.scalar(select(LinkChallenge).where(LinkChallenge.code_hash == code_hash).with_for_update())
    if not challenge or challenge.consumed_at is not None or is_expired(challenge.expires_at):
        raise HTTPException(status_code=400, detail="Code de liaison invalide, expiré ou déjà utilisé.")
    existing = db.scalar(select(LinkedAppAccount).where(
        LinkedAppAccount.client_id == challenge.client_id,
        LinkedAppAccount.external_account_id == challenge.external_account_id,
    ))
    if existing:
        raise HTTPException(status_code=409, detail="Ce compte applicatif est déjà rattaché à un compte CRYPT.")
    link = LinkedAppAccount(
        crypt_account_id=account.id, client_id=challenge.client_id,
        external_account_id=challenge.external_account_id,
        display_name=challenge.display_name, external_email=challenge.external_email,
    )
    challenge.consumed_at = utcnow()
    db.add(link)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Ce compte applicatif est déjà rattaché à un compte CRYPT.") from None
    return {"message": "Compte applicatif rattaché avec succès.", "link_id": link.id}


@app.delete("/api/v1/links/{link_id}")
def unlink_account(link_id: str, account: CryptAccount = Depends(get_current_account), db: Session = Depends(get_db)):
    link = db.scalar(select(LinkedAppAccount).where(LinkedAppAccount.id == link_id, LinkedAppAccount.crypt_account_id == account.id))
    if not link:
        raise HTTPException(status_code=404, detail="Lien introuvable.")
    db.delete(link)
    db.commit()
    return {"message": "Compte applicatif détaché de votre compte CRYPT."}


@app.post("/api/v1/integrations/link-challenges", status_code=201)
def create_link_challenge(
    data: LinkChallengeInput,
    x_crypt_app_id: str = Header(alias="X-CRYPT-APP-ID"),
    x_crypt_app_secret: str = Header(alias="X-CRYPT-APP-SECRET"),
    db: Session = Depends(get_db),
):
    """Called only by an app backend after it has authenticated its local user."""
    client = get_app_client(db, x_crypt_app_id, x_crypt_app_secret)
    if len(data.external_account_id.strip()) == 0:
        raise HTTPException(status_code=422, detail="Identifiant applicatif requis.")
    raw_code = secrets.token_urlsafe(6).replace("-", "").replace("_", "").upper()[:8]
    challenge = LinkChallenge(
        client_id=client.client_id,
        external_account_id=data.external_account_id.strip(),
        display_name=(data.display_name or "").strip() or None,
        external_email=(data.external_email or "").strip().lower() or None,
        code_hash=hash_code(raw_code), expires_at=utcnow() + timedelta(minutes=LINK_MINUTES),
    )
    db.add(challenge)
    db.commit()
    return {"code": raw_code, "expires_at": challenge.expires_at.isoformat(), "client_id": client.client_id, "instructions": "Le titulaire du compte doit saisir ce code dans son espace CRYPT."}


@app.post("/api/v1/integrations/auto-link", status_code=201)
def auto_link_account(
    data: AutoLinkInput,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_crypt_app_id: str = Header(alias="X-CRYPT-APP-ID"),
    x_crypt_app_secret: str = Header(alias="X-CRYPT-APP-SECRET"),
    db: Session = Depends(get_db),
):
    """Attach an app account created just-in-time after a valid CRYPT sign-in."""
    client = get_app_client(db, x_crypt_app_id, x_crypt_app_secret)
    if not client.allow_auto_provision:
        raise HTTPException(status_code=403, detail="Le provisionnement automatique n'est pas autorisé pour cette application.")
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Jeton CRYPT Bearer requis.")
    payload = verify_token(authorization.split(" ", 1)[1].strip(), audience=client.client_id)
    if payload.get("typ") != "access":
        raise HTTPException(status_code=401, detail="Un jeton d'accès CRYPT est requis.")
    account = db.get(CryptAccount, payload.get("account_id"))
    if not account or not account.is_active or not account.email_verified or account.crypt_id != data.crypt_id:
        raise HTTPException(status_code=403, detail="Le jeton ne correspond pas à cette identité CRYPT active.")
    external_id = data.external_account_id.strip()
    existing = db.scalar(select(LinkedAppAccount).where(
        LinkedAppAccount.client_id == client.client_id,
        LinkedAppAccount.external_account_id == external_id,
    ))
    if existing:
        if existing.crypt_account_id != account.id:
            raise HTTPException(status_code=409, detail="Ce compte applicatif appartient déjà à une autre identité CRYPT.")
        return {"status": "already_linked", "link_id": existing.id, "crypt_id": account.crypt_id}
    link = LinkedAppAccount(
        crypt_account_id=account.id,
        client_id=client.client_id,
        external_account_id=external_id,
        display_name=(data.display_name or "").strip() or None,
        external_email=(data.external_email or "").strip().lower() or None,
    )
    db.add(link)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Ce compte applicatif est déjà rattaché à une autre identité CRYPT.") from None
    return {"status": "linked", "link_id": link.id, "crypt_id": account.crypt_id}


@app.post("/api/v1/admin/apps", status_code=201, dependencies=[Depends(require_admin)])
def create_app_client(data: AppCreateInput, db: Session = Depends(get_db)):
    if db.get(AppClient, data.client_id):
        raise HTTPException(status_code=409, detail="Cette application est déjà enregistrée.")
    for uri in data.redirect_uris:
        p = urlsplit(uri)
        if p.scheme != "https" and not (APP_ENV != "production" and p.hostname in {"localhost", "127.0.0.1"}):
            raise HTTPException(status_code=422, detail="Chaque redirect_uri doit utiliser HTTPS (sauf localhost en développement).")
    secret = secrets.token_urlsafe(36)
    client = AppClient(
        client_id=data.client_id, name=data.name.strip(), secret_hash=password_hasher.hash(secret),
        confidential=data.confidential, redirect_uris=data.redirect_uris,
        allow_auto_provision=data.allow_auto_provision,
    )
    db.add(client)
    db.commit()
    return {"client_id": client.client_id, "name": client.name, "client_secret": secret, "warning": "Ce secret ne sera affiché qu'une fois. Conservez-le dans les variables d'environnement du serveur de l'application."}


@app.get("/oauth/authorize", include_in_schema=False)
def oauth_authorize(
    request: Request,
    client_id: str,
    redirect_uri: str,
    response_type: str = "code",
    state: str = "",
    nonce: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "S256",
    scope: str = "openid profile email crypt_id",
    db: Session = Depends(get_db),
):
    requested_scopes = set(scope.split())
    if response_type != "code" or code_challenge_method != "S256" or len(code_challenge) < 43 or not state or not nonce or "openid" not in requested_scopes or not requested_scopes.issubset({"openid", "profile", "email", "crypt_id", "linked_accounts"}):
        raise HTTPException(status_code=400, detail="Requête OAuth invalide : Authorization Code + PKCE S256, state et nonce sont requis.")
    client = db.get(AppClient, client_id)
    if not client or not client.is_active or redirect_uri not in (client.redirect_uris or []):
        raise HTTPException(status_code=400, detail="Application ou adresse de retour non autorisée.")
    token = request.cookies.get(COOKIE_NAME, "")
    if not token:
        return RedirectResponse(url="/?next=" + quote(request.url.path + "?" + request.url.query, safe=""), status_code=303)
    payload = verify_token(token, audience="crypt-enterprise")
    account = db.get(CryptAccount, payload.get("sub"))
    if not account or not account.email_verified or not account.is_active:
        raise HTTPException(status_code=401, detail="Session CRYPT non valide.")
    raw_code = secrets.token_urlsafe(32)
    auth_code = OAuthCode(
        code_hash=hash_code(raw_code), account_id=account.id, client_id=client.client_id,
        redirect_uri=redirect_uri, state=state, nonce=nonce,
        code_challenge=code_challenge, scopes=scope,
        expires_at=utcnow() + timedelta(minutes=5),
    )
    db.add(auth_code)
    db.commit()
    return RedirectResponse(add_query(redirect_uri, {"code": raw_code, "state": state}), status_code=303)


@app.post("/oauth/token")
def oauth_token(data: OAuthTokenInput, db: Session = Depends(get_db)):
    if data.grant_type != "authorization_code":
        raise HTTPException(status_code=400, detail="grant_type non pris en charge.")
    client = db.get(AppClient, data.client_id)
    if not client or not client.is_active:
        raise HTTPException(status_code=401, detail="Client OAuth inconnu.")
    if client.confidential:
        if not data.client_secret:
            raise HTTPException(status_code=401, detail="client_secret requis.")
        try:
            password_hasher.verify(client.secret_hash, data.client_secret)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            raise HTTPException(status_code=401, detail="client_secret invalide.") from None
    auth_code = db.scalar(select(OAuthCode).where(OAuthCode.code_hash == hash_code(data.code)).with_for_update())
    if not auth_code or auth_code.consumed_at or is_expired(auth_code.expires_at):
        raise HTTPException(status_code=400, detail="Code OAuth invalide, expiré ou déjà consommé.")
    if auth_code.client_id != client.client_id or auth_code.redirect_uri != data.redirect_uri:
        raise HTTPException(status_code=400, detail="Code OAuth émis pour un autre client ou une autre adresse.")
    verifier_digest = __import__("base64").urlsafe_b64encode(hashlib.sha256(data.code_verifier.encode()).digest()).decode().rstrip("=")
    if not hmac.compare_digest(verifier_digest, auth_code.code_challenge):
        raise HTTPException(status_code=400, detail="Vérification PKCE échouée.")
    account = db.get(CryptAccount, auth_code.account_id)
    if not account or not account.is_active:
        raise HTTPException(status_code=401, detail="Compte CRYPT indisponible.")
    auth_code.consumed_at = utcnow()
    db.commit()
    linked = db.scalars(select(LinkedAppAccount).where(
        LinkedAppAccount.crypt_account_id == account.id, LinkedAppAccount.client_id == client.client_id
    )).all()
    granted_scopes = set(auth_code.scopes.split())
    claims = {
        "nonce": auth_code.nonce,
        "scope": auth_code.scopes,
        "allow_auto_provision": client.allow_auto_provision,
    }
    if "email" in granted_scopes:
        claims.update({"email": account.email, "email_verified": account.email_verified})
    if "profile" in granted_scopes:
        claims.update({"name": account.full_name, "phone": account.phone})
    if "linked_accounts" in granted_scopes:
        claims["linked_account_ids"] = [row.external_account_id for row in linked]
    access = issue_token(account, audience=client.client_id, token_type="access", extra=claims)
    identity = issue_token(account, audience=client.client_id, token_type="id", extra=claims, subject=account.crypt_id)
    return {"access_token": access, "id_token": identity, "token_type": "Bearer", "expires_in": ACCESS_MINUTES * 60, "scope": auth_code.scopes}


@app.get("/oauth/userinfo")
def oauth_userinfo(request: Request, db: Session = Depends(get_db)):
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer token requis.")
    payload = verify_token(auth[7:].strip())
    if payload.get("typ") != "access":
        raise HTTPException(status_code=401, detail="Un jeton d’accès CRYPT est requis.")
    client = db.get(AppClient, payload.get("aud"))
    account = db.scalar(select(CryptAccount).where(CryptAccount.id == payload.get("account_id"), CryptAccount.is_active.is_(True)))
    if not client or not account or payload.get("typ") not in {"access", "id"}:
        raise HTTPException(status_code=401, detail="Jeton CRYPT invalide.")
    granted_scopes = set(str(payload.get("scope", "")).split())
    result = {"sub": account.crypt_id}
    if "crypt_id" in granted_scopes:
        result["crypt_id"] = account.crypt_id
    if "email" in granted_scopes:
        result.update({"email": account.email, "email_verified": account.email_verified})
    if "profile" in granted_scopes:
        result.update({"name": account.full_name, "phone": account.phone})
    return result


@app.post("/oauth/introspect")
def oauth_introspect(
    data: dict,
    x_crypt_app_id: str = Header(alias="X-CRYPT-APP-ID"),
    x_crypt_app_secret: str = Header(alias="X-CRYPT-APP-SECRET"),
    db: Session = Depends(get_db),
):
    client = get_app_client(db, x_crypt_app_id, x_crypt_app_secret)
    try:
        payload = verify_token(str(data.get("token", "")), audience=client.client_id)
    except HTTPException:
        return {"active": False}
    if payload.get("typ") not in {"access", "id"}:
        return {"active": False}
    account = db.get(CryptAccount, payload.get("account_id"))
    if not account or not account.is_active:
        return {"active": False}
    granted_scopes = set(str(payload.get("scope", "")).split())
    result = {"active": True, "sub": account.crypt_id, "allow_auto_provision": bool(payload.get("allow_auto_provision"))}
    if "crypt_id" in granted_scopes:
        result["crypt_id"] = account.crypt_id
    if "email" in granted_scopes:
        result["email"] = account.email
    if "profile" in granted_scopes:
        result["name"] = account.full_name
    if "linked_accounts" in granted_scopes:
        result["linked_account_ids"] = payload.get("linked_account_ids", [])
    return result





def require_console_service(
    token: str | None = Header(default=None, alias="X-CRYPT-CONSOLE-TOKEN"),
) -> bool:
    """Autorise uniquement le backend CRYPT Console avec un secret dédié."""
    expected = os.getenv("CRYPT_CONSOLE_SERVICE_TOKEN", "").strip()
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="CRYPT_CONSOLE_SERVICE_TOKEN n'est pas configuré.")
    if not token or not hmac.compare_digest(token.strip(), expected):
        raise HTTPException(status_code=401, detail="Authentification CRYPT Console invalide.")
    return True


@app.get("/api/v1/internal/crypt-console/accounts")
def crypt_console_directory_accounts(
    query: str = "",
    limit: int = 100,
    offset: int = 0,
    _service: bool = Depends(require_console_service),
    db: Session = Depends(get_db),
):
    """Répertoire central des INK ID et de leurs comptes applicatifs vérifiés."""
    limit = max(1, min(int(limit or 100), 200))
    offset = max(0, min(int(offset or 0), 100000))
    statement = (
        select(CryptAccount)
        .options(selectinload(CryptAccount.linked_accounts))
        .order_by(CryptAccount.created_at.desc(), CryptAccount.crypt_id.asc())
    )
    term = str(query or "").strip()
    if term:
        if len(term) < 3:
            raise HTTPException(status_code=422, detail="Saisis au moins 3 caractères pour rechercher.")
        pattern = "%" + term.replace("%", "\\%").replace("_", "\\_") + "%"
        statement = statement.where(or_(
            CryptAccount.crypt_id.ilike(pattern, escape="\\"),
            CryptAccount.full_name.ilike(pattern, escape="\\"),
            CryptAccount.email.ilike(pattern, escape="\\"),
            CryptAccount.legacy_think_id.ilike(pattern, escape="\\"),
            CryptAccount.linked_accounts.any(LinkedAppAccount.external_account_id.ilike(pattern, escape="\\")),
            CryptAccount.linked_accounts.any(LinkedAppAccount.display_name.ilike(pattern, escape="\\")),
        ))
    rows = db.scalars(statement.offset(offset).limit(limit + 1)).unique().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    clients = {
        client.client_id: client
        for client in db.scalars(select(AppClient)).all()
    }
    accounts = []
    for account in rows:
        linked = []
        for row in sorted(account.linked_accounts, key=lambda item: (item.client_id, item.created_at)):
            client = clients.get(row.client_id)
            linked.append({
                "client_id": row.client_id,
                "app_name": client.name if client else row.client_id,
                "app_active": bool(client.is_active) if client else False,
                "external_account_id": row.external_account_id,
                "display_name": row.display_name,
                "verified_at": row.verified_at.isoformat() if row.verified_at else None,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            })
        accounts.append({
            "crypt_id": account.crypt_id,
            "full_name": account.full_name,
            "email": account.email,
            "think_id": account.legacy_think_id,
            "is_active": bool(account.is_active),
            "email_verified": bool(account.email_verified),
            "created_at": account.created_at.isoformat() if account.created_at else None,
            "linked_accounts": linked,
        })
    return {
        "status": True,
        "data": accounts,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": offset + len(accounts) if has_more else None,
        },
    }


@app.get("/api/v1/admin/apps", dependencies=[Depends(require_admin)])
def admin_list_apps(db: Session = Depends(get_db)):
    clients = db.scalars(select(AppClient).order_by(AppClient.name)).all()
    return {"apps": [{"client_id": c.client_id, "name": c.name, "confidential": c.confidential, "allow_auto_provision": c.allow_auto_provision, "is_active": c.is_active, "redirect_uris": c.redirect_uris} for c in clients]}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), reload=APP_ENV != "production")
