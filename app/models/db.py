"""Database connection helpers and audit logging for UniSecure."""

import sqlite3
from flask import current_app, g


def get_db() -> sqlite3.Connection:
    """Return a request-scoped SQLite connection with foreign keys enabled."""
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE_PATH"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exception=None) -> None:
    """Close the request-scoped SQLite connection if open."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def log_audit(
    action: str,
    target_type: str,
    target_id: str | int | None = None,
    details: str = "",
    actor_id: int | None = None,
    ip_address: str = "127.0.0.1",
) -> None:
    """Persist an activity record in audit_logs."""
    db = get_db()
    db.execute(
        """
        INSERT INTO audit_logs (actor_id, action, target_type, target_id, details, ip_address)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            actor_id,
            action,
            target_type,
            str(target_id) if target_id is not None else None,
            details,
            ip_address,
        ),
    )
    db.commit()


def delete_user_account(user_id: int, fallback_admin_id: int) -> tuple[bool, str]:
    """Remove a student or faculty account and clean up foreign-key references."""
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        return False, "User not found."
    if target["role"] not in ("student", "faculty"):
        return False, "Only student or faculty accounts can be removed."

    db.execute("UPDATE audit_logs SET actor_id = NULL WHERE actor_id = ?", (user_id,))
    db.execute("UPDATE grades SET updated_by = NULL WHERE updated_by = ?", (user_id,))
    db.execute("DELETE FROM documents WHERE owner_id = ?", (user_id,))
    db.execute("DELETE FROM enrollments WHERE student_id = ?", (user_id,))
    if target["role"] == "faculty":
        db.execute(
            "UPDATE course_offerings SET faculty_id = ? WHERE faculty_id = ?",
            (fallback_admin_id, user_id),
        )
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    return True, f"Removed {target['role']} account '{target['username']}'."


def create_course_with_offering(
    code: str,
    title: str,
    credit_hours: int,
    department_id: int,
    description: str,
    semester: str,
    faculty_id: int,
    capacity: int,
    schedule: str,
) -> int:
    """Create a course (or reuse matching code) and a new course offering; returns offering_id."""
    db = get_db()
    clean_code = code.strip().upper()
    existing = db.execute("SELECT id FROM courses WHERE code = ?", (clean_code,)).fetchone()
    if existing:
        course_id = existing["id"]
    else:
        cur = db.execute(
            """
            INSERT INTO courses (code, title, credit_hours, department_id, description)
            VALUES (?, ?, ?, ?, ?)
            """,
            (clean_code, title.strip(), credit_hours, department_id, description.strip()),
        )
        course_id = cur.lastrowid

    off_cur = db.execute(
        """
        INSERT INTO course_offerings (course_id, semester, faculty_id, capacity, schedule, notice_board)
        VALUES (?, ?, ?, ?, ?, '')
        """,
        (course_id, semester.strip(), faculty_id, capacity, schedule.strip()),
    )
    db.commit()
    return off_cur.lastrowid


def delete_course_offering(offering_id: int) -> tuple[bool, str]:
    """Remove a course offering and clean up dependent enrollments, grades, and documents."""
    db = get_db()
    offering = db.execute(
        """
        SELECT co.id, co.course_id, c.code, c.title
        FROM course_offerings co
        JOIN courses c ON c.id = co.course_id
        WHERE co.id = ?
        """,
        (offering_id,),
    ).fetchone()
    if offering is None:
        return False, "Course offering not found."

    db.execute("UPDATE documents SET offering_id = NULL WHERE offering_id = ?", (offering_id,))
    db.execute("DELETE FROM enrollments WHERE offering_id = ?", (offering_id,))
    db.execute("DELETE FROM course_offerings WHERE id = ?", (offering_id,))
    remaining = db.execute(
        "SELECT COUNT(*) AS cnt FROM course_offerings WHERE course_id = ?",
        (offering["course_id"],),
    ).fetchone()["cnt"]
    if remaining == 0:
        db.execute("DELETE FROM courses WHERE id = ?", (offering["course_id"],))
    db.commit()
    return True, f"Removed course {offering['code']} – {offering['title']}."
