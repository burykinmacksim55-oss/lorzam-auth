import hashlib
import sqlite3
import os
import json
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="LORZAM Auth Server")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            subscription_end TEXT,
            is_admin INTEGER DEFAULT 0,
            created_by TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)
    # Create default admin if not exists
    cursor = conn.execute("SELECT id FROM users WHERE login = ?", ("admin",))
    if not cursor.fetchone():
        pwd_hash = hashlib.sha256("admin123".encode()).hexdigest()
        far_future = "2099-12-31T23:59:59"
        conn.execute(
            "INSERT INTO users (login, password_hash, subscription_end, is_admin) VALUES (?, ?, ?, 1)",
            ("admin", pwd_hash, far_future),
        )
    conn.commit()
    conn.close()


init_db()


class LoginRequest(BaseModel):
    login: str
    password: str


class RegisterRequest(BaseModel):
    admin_login: str
    admin_password: str
    new_login: str
    new_password: str
    days: int  # 1, 3, 7, 30


class ExtendRequest(BaseModel):
    admin_login: str
    admin_password: str
    user_login: str
    additional_days: int


def verify_admin(login: str, password: str):
    conn = get_db()
    pwd_hash = hashlib.sha256(password.encode()).hexdigest()
    cursor = conn.execute(
        "SELECT is_admin FROM users WHERE login = ? AND password_hash = ?",
        (login, pwd_hash),
    )
    row = cursor.fetchone()
    conn.close()
    if not row or not row["is_admin"]:
        raise HTTPException(status_code=403, detail="Доступ запрещён")


@app.post("/login")
def login(req: LoginRequest):
    conn = get_db()
    pwd_hash = hashlib.sha256(req.password.encode()).hexdigest()
    cursor = conn.execute(
        "SELECT subscription_end, is_admin FROM users WHERE login = ? AND password_hash = ?",
        (req.login, pwd_hash),
    )
    row = cursor.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    sub_end = row["subscription_end"]
    now = datetime.utcnow().isoformat()
    is_admin = bool(row["is_admin"])
    active = is_admin or (sub_end and sub_end > now)
    return {
        "success": True,
        "is_admin": is_admin,
        "subscription_end": sub_end,
        "active": bool(active),
    }


@app.post("/register")
def register(req: RegisterRequest):
    verify_admin(req.admin_login, req.admin_password)
    if req.days not in (1, 3, 7, 30):
        raise HTTPException(status_code=400, detail="Недопустимый срок подписки")
    conn = get_db()
    pwd_hash = hashlib.sha256(req.new_password.encode()).hexdigest()
    sub_end = (datetime.utcnow() + timedelta(days=req.days)).isoformat()
    try:
        conn.execute(
            "INSERT INTO users (login, password_hash, subscription_end, created_by) VALUES (?, ?, ?, ?)",
            (req.new_login, pwd_hash, sub_end, req.admin_login),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=409, detail="Логин уже занят")
    conn.close()
    return {"success": True, "subscription_end": sub_end}


@app.post("/extend")
def extend(req: ExtendRequest):
    verify_admin(req.admin_login, req.admin_password)
    conn = get_db()
    cursor = conn.execute(
        "SELECT subscription_end FROM users WHERE login = ?",
        (req.user_login,),
    )
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    old_end = row["subscription_end"]
    if old_end and old_end > datetime.utcnow().isoformat():
        new_end = (datetime.fromisoformat(old_end) + timedelta(days=req.additional_days)).isoformat()
    else:
        new_end = (datetime.utcnow() + timedelta(days=req.additional_days)).isoformat()
    conn.execute(
        "UPDATE users SET subscription_end = ? WHERE login = ?",
        (new_end, req.user_login),
    )
    conn.commit()
    conn.close()
    return {"success": True, "subscription_end": new_end}


@app.get("/users")
def list_users(admin_login: str, admin_password: str):
    verify_admin(admin_login, admin_password)
    conn = get_db()
    cursor = conn.execute(
        "SELECT login, subscription_end, is_admin, created_by, created_at FROM users ORDER BY created_at DESC"
    )
    rows = cursor.fetchall()
    conn.close()
    return {
        "users": [
            {
                "login": r["login"],
                "subscription_end": r["subscription_end"],
                "is_admin": bool(r["is_admin"]),
                "created_by": r["created_by"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
    }


@app.get("/")
def root():
    return {"status": "LORZAM Auth Server running"}