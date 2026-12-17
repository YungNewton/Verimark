import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def database(path):
    con = sqlite3.connect(str(path), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=15000")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init_db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with database(path) as con:
        con.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin','invigilator')),
            active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            matric TEXT NOT NULL UNIQUE COLLATE NOCASE,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            email TEXT,
            department TEXT NOT NULL,
            level TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
            demo_enrolled INTEGER NOT NULL DEFAULT 0 CHECK (demo_enrolled IN (0,1)),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS exams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL UNIQUE COLLATE NOCASE,
            title TEXT NOT NULL,
            department TEXT NOT NULL,
            level TEXT NOT NULL,
            exam_date TEXT NOT NULL,
            start_time TEXT NOT NULL,
            duration INTEGER NOT NULL CHECK(duration BETWEEN 15 AND 600),
            venue TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'scheduled' CHECK(status IN ('scheduled','active','completed')),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE RESTRICT,
            exam_id INTEGER NOT NULL REFERENCES exams(id) ON DELETE RESTRICT,
            recorded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            verified_at TEXT NOT NULL,
            verification_mode TEXT NOT NULL CHECK (verification_mode IN ('simulation')),
            UNIQUE(student_id,exam_id)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            user_email TEXT,
            event TEXT NOT NULL,
            result TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            ip_address TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_students_department ON students(department);
        CREATE INDEX IF NOT EXISTS idx_exams_date ON exams(exam_date);
        CREATE INDEX IF NOT EXISTS idx_attendance_exam ON attendance(exam_id);
        CREATE INDEX IF NOT EXISTS idx_attendance_time ON attendance(verified_at);
        CREATE INDEX IF NOT EXISTS idx_logs_created ON security_logs(created_at);
        CREATE INDEX IF NOT EXISTS idx_logs_auth_email ON security_logs(user_email,event,created_at);
        """)


def add_log(con, event, result="success", actor_id=None, email=None, details="", ip=None):
    con.execute("""INSERT INTO security_logs
        (actor_id,user_email,event,result,details,ip_address,created_at)
        VALUES(?,?,?,?,?,?,?)""",
        (actor_id, email, event, result, str(details)[:350], ip, now_iso()))
