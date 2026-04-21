"""
SeQue – Database Module
========================
Persistence layer using **SQLModel** (Pydantic + SQLAlchemy) backed by a
local SQLite database.

Design Highlights
-----------------
* The ``PasswordEntry`` model stores *only* the encrypted password —
  plaintext never touches disk.
* Timestamps (``created_at``, ``updated_at``) enable audit trails and
  sort-by-recent UX.
* Every public function accepts a ``Session`` so the caller (the UI layer)
  controls transaction boundaries.
* A lightweight ``get_engine`` / ``create_tables`` bootstrap keeps the DB
  lifecycle explicit.
"""

from __future__ import annotations

import datetime as _dt
from pathlib import Path
from typing import List, Optional, Sequence

from sqlmodel import Field, Session, SQLModel, create_engine, select, col

# ---------------------------------------------------------------------------
#  Model
# ---------------------------------------------------------------------------

class PasswordEntry(SQLModel, table=True):
    """A single credential stored in the vault."""

    __tablename__ = "password_entries"

    id: Optional[int] = Field(default=None, primary_key=True)
    site_name: str = Field(index=True, min_length=1, max_length=256)
    username: str = Field(min_length=1, max_length=256)
    encrypted_password: str  # Fernet token
    category: str = Field(default="General", max_length=64)
    notes: str = Field(default="")
    created_at: str = Field(
        default_factory=lambda: _dt.datetime.now(_dt.timezone.utc).isoformat()
    )
    updated_at: str = Field(
        default_factory=lambda: _dt.datetime.now(_dt.timezone.utc).isoformat()
    )


# ---------------------------------------------------------------------------
#  Engine bootstrap
# ---------------------------------------------------------------------------

_engine = None


def _data_dir() -> Path:
    d = Path(__file__).resolve().parent / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_engine():
    """Return (and cache) the SQLAlchemy engine for the local SQLite DB."""
    global _engine
    if _engine is None:
        db_path = _data_dir() / "seque_vault.db"
        _engine = create_engine(
            f"sqlite:///{db_path}",
            echo=False,
            connect_args={"check_same_thread": False},
        )
    return _engine


def create_tables() -> None:
    """Create all SQLModel tables (idempotent)."""
    SQLModel.metadata.create_all(get_engine())


def get_session() -> Session:
    """Convenience: return a new ``Session`` bound to the cached engine."""
    return Session(get_engine())


# ---------------------------------------------------------------------------
#  CRUD helpers
# ---------------------------------------------------------------------------

def add_entry(
    session: Session,
    site_name: str,
    username: str,
    encrypted_password: str,
    category: str = "General",
    notes: str = "",
) -> PasswordEntry:
    """Insert a new credential and return the persisted object."""
    entry = PasswordEntry(
        site_name=site_name.strip(),
        username=username.strip(),
        encrypted_password=encrypted_password,
        category=category.strip(),
        notes=notes.strip(),
    )
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry


def get_all_entries(session: Session) -> List[PasswordEntry]:
    """Return every entry ordered by most-recently-created first."""
    stmt = select(PasswordEntry).order_by(col(PasswordEntry.created_at).desc())
    return list(session.exec(stmt).all())


def search_entries(session: Session, query: str) -> List[PasswordEntry]:
    """Case-insensitive search on ``site_name`` or ``username``."""
    q = f"%{query.strip()}%"
    stmt = (
        select(PasswordEntry)
        .where(
            (col(PasswordEntry.site_name).ilike(q))
            | (col(PasswordEntry.username).ilike(q))
        )
        .order_by(col(PasswordEntry.created_at).desc())
    )
    return list(session.exec(stmt).all())


def get_entry_by_id(session: Session, entry_id: int) -> Optional[PasswordEntry]:
    """Fetch a single entry by primary key, or ``None``."""
    return session.get(PasswordEntry, entry_id)


def update_entry(
    session: Session,
    entry_id: int,
    *,
    site_name: Optional[str] = None,
    username: Optional[str] = None,
    encrypted_password: Optional[str] = None,
    category: Optional[str] = None,
    notes: Optional[str] = None,
) -> Optional[PasswordEntry]:
    """Partial update – only supplied fields are overwritten."""
    entry = session.get(PasswordEntry, entry_id)
    if entry is None:
        return None
    if site_name is not None:
        entry.site_name = site_name.strip()
    if username is not None:
        entry.username = username.strip()
    if encrypted_password is not None:
        entry.encrypted_password = encrypted_password
    if category is not None:
        entry.category = category.strip()
    if notes is not None:
        entry.notes = notes.strip()
    entry.updated_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry


def delete_entry(session: Session, entry_id: int) -> bool:
    """Delete by primary key. Returns ``True`` if the row existed."""
    entry = session.get(PasswordEntry, entry_id)
    if entry is None:
        return False
    session.delete(entry)
    session.commit()
    return True


def re_encrypt_all(
    session: Session,
    decrypt_fn,
    encrypt_fn,
    old_key: bytes,
    new_key: bytes,
) -> None:
    """
    Re-encrypt every stored password with a new Fernet key.

    ``decrypt_fn(token, key) -> str`` and ``encrypt_fn(plaintext, key) -> str``
    are typically ``security.decrypt`` / ``security.encrypt``.
    """
    entries = get_all_entries(session)
    for entry in entries:
        plain = decrypt_fn(entry.encrypted_password, old_key)
        entry.encrypted_password = encrypt_fn(plain, new_key)
        entry.updated_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
        session.add(entry)
    session.commit()
