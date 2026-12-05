"""One-time, idempotent migration of Think users into CRYPT Enterprise.

Required environment variables:
  THINK_DATABASE_URL=...  (read-only connection to the current Think database)
  CRYPT_DATABASE_URL=...  (write connection to the new CRYPT database)

Run only after backups of both databases have been verified.
"""
from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone

from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import main as crypt_main  # noqa: E402

SOURCE_URL = os.getenv("THINK_DATABASE_URL", "").strip()
if SOURCE_URL.startswith("postgres://"):
    SOURCE_URL = SOURCE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif SOURCE_URL.startswith("postgresql://"):
    SOURCE_URL = SOURCE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
if not SOURCE_URL:
    raise SystemExit("THINK_DATABASE_URL is required.")
if not os.getenv("CRYPT_DATABASE_URL"):
    raise SystemExit("CRYPT_DATABASE_URL is required.")

source_engine = create_engine(SOURCE_URL, pool_pre_ping=True)
crypt_main.Base.metadata.create_all(bind=crypt_main.engine)


def as_utc(value):
    if value is None:
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def run():
    migrated = 0
    skipped = 0
    conflicts = []
    with source_engine.connect() as source:
        names = source.execute(text("SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'think_users'")).fetchall()
        if not names:
            raise SystemExit("Source table think_users was not found.")
        rows = source.execute(text("""
            SELECT id, think_id, crypt_id, email, password_hash, full_name,
                   phone, is_active, created_at
            FROM think_users ORDER BY id
        """)).mappings().all()

    with Session(crypt_main.engine, expire_on_commit=False) as db:
        for row in rows:
            think_id = str(row["think_id"] or "").strip() or None
            email = str(row["email"] or "").strip().lower()
            crypt_id = str(row["crypt_id"] or "").strip().upper()
            if not email or not row["password_hash"] or not row["full_name"]:
                conflicts.append(f"Think user {row['id']}: missing email, password hash or name")
                continue
            if not re.fullmatch(r"INK_[A-Z0-9]{15}", crypt_id):
                crypt_id = crypt_main.new_crypt_id(db)
            existing = db.scalar(select(crypt_main.CryptAccount).where(crypt_main.CryptAccount.crypt_id == crypt_id))
            if existing:
                if existing.email == email and (not think_id or not existing.legacy_think_id or existing.legacy_think_id == think_id):
                    if think_id and not existing.legacy_think_id:
                        existing.legacy_think_id = think_id
                    db.commit()
                    skipped += 1
                    continue
                conflicts.append(f"Think user {row['id']}: INK ID {crypt_id} already belongs to a different identity")
                continue
            email_owner = db.scalar(select(crypt_main.CryptAccount).where(crypt_main.CryptAccount.email == email))
            if email_owner:
                conflicts.append(f"Think user {row['id']}: email {email} already belongs to {email_owner.crypt_id}; manual identity review required")
                continue
            phone = None
            raw_phone = str(row["phone"] or "").strip()
            if raw_phone:
                try:
                    phone = crypt_main.normalise_phone(raw_phone)
                except Exception:
                    phone = None
                if phone and db.scalar(select(crypt_main.CryptAccount.id).where(crypt_main.CryptAccount.phone == phone)):
                    phone = None  # Keep the record importable; user must add/verify a unique phone later.
            account = crypt_main.CryptAccount(
                crypt_id=crypt_id,
                legacy_think_id=think_id,
                full_name=str(row["full_name"]).strip(),
                email=email,
                phone=phone,
                password_hash=str(row["password_hash"]),
                country="RDC",
                preferred_currency="CDF",
                email_verified=False,  # Require a fresh verification before allowing CRYPT sign-in.
                phone_verified=False,
                is_active=bool(row["is_active"]),
                created_at=as_utc(row["created_at"]),
            )
            db.add(account)
            try:
                db.commit()
                migrated += 1
            except IntegrityError:
                db.rollback()
                conflicts.append(f"Think user {row['id']}: database uniqueness conflict; manual review required")

    print(f"Migrated: {migrated}; already present: {skipped}; conflicts: {len(conflicts)}")
    for item in conflicts:
        print("CONFLICT:", item)
    if conflicts:
        raise SystemExit(2)


if __name__ == "__main__":
    try:
        run()
    finally:
        source_engine.dispose()
        crypt_main.engine.dispose()
