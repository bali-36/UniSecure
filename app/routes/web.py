"""Hardened Web UI routes for UniSecure (Phase 3)."""

import sqlite3
from pathlib import Path
from uuid import uuid4

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename

from app.models.db import (
    create_course_with_offering,
    delete_course_offering,
    delete_user_account,
    get_db,
    log_audit,
)
from app.routes.api import VALID_LETTERS, _can_access_document, _is_allowed_upload
from app.services.auth_service import (
    authenticate_user,
    clear_failed_logins,
    is_rate_limited,
    load_current_user,
    login_required,
    record_failed_login,
    register_student,
    roles_required,
)

web_bp = Blueprint("web", __name__)


@web_bp.route("/")
def index():
    """Redirect authenticated users to dashboard, otherwise to login."""
    if load_current_user() is not None:
        return redirect(url_for("web.dashboard"))
    return redirect(url_for("web.login"))


@web_bp.route("/login", methods=["GET", "POST"])
def login():
    """Render and handle browser login form with rate limiting."""
    if request.method == "POST":
        client_ip = request.remote_addr or "127.0.0.1"
        if is_rate_limited(client_ip):
            flash("Too many failed login attempts. Please wait a minute.", "danger")
            return render_template("login.html"), 429

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = authenticate_user(username, password)
        if user is None:
            record_failed_login(client_ip)
            log_audit("LOGIN_FAILED", "auth", username, "Invalid web login", ip_address=client_ip)
            flash("Invalid username or password.", "danger")
            return render_template("login.html"), 401

        clear_failed_logins(client_ip)
        session.clear()
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        log_audit(
            "LOGIN_SUCCESS",
            "user",
            user["id"],
            f"Web login as {user['role']}",
            actor_id=user["id"],
            ip_address=client_ip,
        )
        return redirect(url_for("web.dashboard"))

    return render_template("login.html")


@web_bp.route("/register", methods=["GET", "POST"])
def register():
    """Render and handle student self-registration."""
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        full_name = (request.form.get("full_name") or "").strip()
        identifier_no = (request.form.get("identifier_no") or "").strip()
        if not all([username, email, password, full_name, identifier_no]):
            flash("All fields are required.", "warning")
            return render_template("register.html"), 400
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "warning")
            return render_template("register.html"), 400

        try:
            user = register_student(username, email, password, full_name, identifier_no)
        except sqlite3.IntegrityError:
            flash("Username, email, or roll number already exists.", "danger")
            return render_template("register.html"), 409

        log_audit(
            "USER_REGISTERED",
            "user",
            user["id"],
            f"Web self-registration {user['username']}",
            actor_id=user["id"],
            ip_address=request.remote_addr or "127.0.0.1",
        )
        flash("Account created. Please sign in.", "success")
        return redirect(url_for("web.login"))

    return render_template("register.html")


@web_bp.route("/logout", methods=["POST"])
def logout():
    """Log out current browser user."""
    user = load_current_user()
    if user is not None:
        log_audit(
            "LOGOUT",
            "user",
            user["id"],
            "Web logout",
            actor_id=user["id"],
            ip_address=request.remote_addr or "127.0.0.1",
        )
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("web.login"))


@web_bp.route("/dashboard")
@login_required
def dashboard():
    """Role-aware portal dashboard with strict data scoping."""
    user = load_current_user()
    db = get_db()

    offerings = db.execute(
        """
        SELECT co.id AS offering_id, c.code, c.title, co.semester, co.schedule,
               co.notice_board, co.faculty_id, u.full_name AS faculty_name
        FROM course_offerings co
        JOIN courses c ON c.id = co.course_id
        JOIN users u ON u.id = co.faculty_id
        ORDER BY c.code
        """
    ).fetchall()

    enrollments = []
    grades = []
    faculty_grades = []
    users_list = []
    audit_logs = []

    if user["role"] == "student":
        enrollments = db.execute(
            """
            SELECT e.id, c.code, c.title, co.semester, e.status
            FROM enrollments e
            JOIN course_offerings co ON co.id = e.offering_id
            JOIN courses c ON c.id = co.course_id
            WHERE e.student_id = ?
            """,
            (user["id"],),
        ).fetchall()
        grades = db.execute(
            """
            SELECT g.id, c.code, c.title, g.score, g.letter_grade
            FROM grades g
            JOIN enrollments e ON e.id = g.enrollment_id
            JOIN course_offerings co ON co.id = e.offering_id
            JOIN courses c ON c.id = co.course_id
            WHERE e.student_id = ? AND g.published = 1
            """,
            (user["id"],),
        ).fetchall()
    elif user["role"] == "faculty":
        enrollments = db.execute(
            """
            SELECT e.id, s.full_name AS student_name, s.identifier_no,
                   c.code, c.title, e.status
            FROM enrollments e
            JOIN users s ON s.id = e.student_id
            JOIN course_offerings co ON co.id = e.offering_id
            JOIN courses c ON c.id = co.course_id
            WHERE co.faculty_id = ?
            """,
            (user["id"],),
        ).fetchall()
        faculty_grades = db.execute(
            """
            SELECT g.id AS grade_id, s.full_name AS student_name, s.identifier_no,
                   c.code, g.score, g.letter_grade, g.published
            FROM grades g
            JOIN enrollments e ON e.id = g.enrollment_id
            JOIN users s ON s.id = e.student_id
            JOIN course_offerings co ON co.id = e.offering_id
            JOIN courses c ON c.id = co.course_id
            WHERE co.faculty_id = ?
            ORDER BY c.code, s.full_name
            """,
            (user["id"],),
        ).fetchall()
    else:
        enrollments = db.execute(
            """
            SELECT e.id, s.full_name AS student_name, s.identifier_no,
                   c.code, c.title, e.status
            FROM enrollments e
            JOIN users s ON s.id = e.student_id
            JOIN course_offerings co ON co.id = e.offering_id
            JOIN courses c ON c.id = co.course_id
            ORDER BY e.id DESC
            """
        ).fetchall()
        users_list = db.execute(
            "SELECT id, username, full_name, role, identifier_no FROM users ORDER BY id"
        ).fetchall()
        audit_logs = db.execute(
            """
            SELECT a.id, a.action, a.target_type, a.target_id, a.details, a.created_at,
                   u.username AS actor_username
            FROM audit_logs a
            LEFT JOIN users u ON u.id = a.actor_id
            ORDER BY a.id DESC
            LIMIT 15
            """
        ).fetchall()

    all_docs = db.execute("SELECT * FROM documents ORDER BY id").fetchall()
    documents = [d for d in all_docs if _can_access_document(user, d)]

    return render_template(
        "dashboard.html",
        user=user,
        offerings=offerings,
        enrollments=enrollments,
        grades=grades,
        faculty_grades=faculty_grades,
        documents=documents,
        users_list=users_list,
        audit_logs=audit_logs,
    )


@web_bp.route("/courses")
@login_required
def courses():
    """Course catalog page using parameterized search (VULN-04 mitigation)."""
    user = load_current_user()
    q = (request.args.get("q") or "").strip()
    db = get_db()
    sql = """
        SELECT co.id AS offering_id, c.code, c.title, c.credit_hours, c.description,
               co.semester, co.capacity, co.schedule, co.notice_board,
               u.full_name AS faculty_name
        FROM course_offerings co
        JOIN courses c ON c.id = co.course_id
        JOIN users u ON u.id = co.faculty_id
    """
    params: list = []
    if q:
        sql += " WHERE c.code LIKE ? OR c.title LIKE ?"
        like = f"%{q}%"
        params.extend([like, like])
    sql += " ORDER BY c.code"
    rows = db.execute(sql, params).fetchall()

    faculty_list = []
    student_enrollments = {}
    if user["role"] == "admin":
        faculty_list = db.execute(
            "SELECT id, full_name FROM users WHERE role IN ('faculty', 'admin') ORDER BY id"
        ).fetchall()
    elif user["role"] == "student":
        enr_rows = db.execute(
            "SELECT id, offering_id FROM enrollments WHERE student_id = ?",
            (user["id"],),
        ).fetchall()
        student_enrollments = {r["offering_id"]: r["id"] for r in enr_rows}

    return render_template(
        "courses.html",
        user=user,
        offerings=rows,
        q=q,
        faculty_list=faculty_list,
        student_enrollments=student_enrollments,
    )


@web_bp.route("/courses/create", methods=["POST"])
@roles_required("faculty", "admin")
def create_course_web():
    """Create a new course and offering from the web UI (faculty or admin)."""
    user = load_current_user()
    code = (request.form.get("code") or "").strip()
    title = (request.form.get("title") or "").strip()
    semester = (request.form.get("semester") or "Fall 2026").strip()
    schedule = (request.form.get("schedule") or "TBD").strip()
    description = (request.form.get("description") or "").strip()
    credit_hours = request.form.get("credit_hours", type=int) or 3
    capacity = request.form.get("capacity", type=int) or 40

    if not code or not title:
        flash("Course code and title are required.", "warning")
        return redirect(url_for("web.courses"))

    faculty_id = user["id"] if user["role"] == "faculty" else (request.form.get("faculty_id", type=int) or user["id"])
    offering_id = create_course_with_offering(
        code=code,
        title=title,
        credit_hours=credit_hours,
        department_id=1,
        description=description,
        semester=semester,
        faculty_id=faculty_id,
        capacity=capacity,
        schedule=schedule,
    )
    log_audit(
        "COURSE_CREATED",
        "course_offering",
        offering_id,
        f"Web created course {code.upper()} ({title})",
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash(f"Added course {code.upper()} – {title}.", "success")
    return redirect(url_for("web.courses"))


@web_bp.route("/courses/<int:offering_id>/delete", methods=["POST"])
@roles_required("faculty", "admin")
def delete_course_web(offering_id: int):
    """Remove a course offering from the web UI (faculty or admin)."""
    user = load_current_user()
    ok, msg = delete_course_offering(offering_id)
    if not ok:
        flash(msg, "warning")
        return redirect(url_for("web.courses"))
    log_audit(
        "COURSE_DELETED",
        "course_offering",
        offering_id,
        msg,
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash(msg, "info")
    return redirect(url_for("web.courses"))


@web_bp.route("/courses/<int:offering_id>/notice", methods=["POST"])
@roles_required("faculty", "admin")
def update_notice_web(offering_id: int):
    """Update course notice board (CSRF-protected; auto-escaped in template)."""
    user = load_current_user()
    notice = (request.form.get("notice_board") or "").strip()
    db = get_db()
    offering = db.execute("SELECT * FROM course_offerings WHERE id = ?", (offering_id,)).fetchone()
    if offering is None:
        flash("Course offering not found.", "danger")
        return redirect(url_for("web.dashboard"))
    if user["role"] == "faculty" and offering["faculty_id"] != user["id"]:
        flash("You are not assigned to this course.", "danger")
        return redirect(url_for("web.dashboard"))

    db.execute("UPDATE course_offerings SET notice_board = ? WHERE id = ?", (notice, offering_id))
    db.commit()
    log_audit(
        "NOTICE_UPDATED",
        "course_offering",
        offering_id,
        "Web notice updated",
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash("Course notice updated.", "success")
    return redirect(url_for("web.dashboard"))


@web_bp.route("/enrollments/request", methods=["POST"])
@login_required
def request_enrollment_web():
    """Submit enrollment request (CSRF-protected + capacity check)."""
    user = load_current_user()
    if user["role"] != "student":
        flash("Only students can submit self-enrollment requests.", "warning")
        return redirect(url_for("web.courses"))

    offering_id = request.form.get("offering_id", type=int)
    if not offering_id:
        flash("Invalid course offering.", "danger")
        return redirect(url_for("web.courses"))

    db = get_db()
    offering = db.execute("SELECT * FROM course_offerings WHERE id = ?", (offering_id,)).fetchone()
    if offering is None:
        flash("Course offering not found.", "danger")
        return redirect(url_for("web.courses"))

    cnt = db.execute(
        "SELECT COUNT(*) AS cnt FROM enrollments WHERE offering_id = ? AND status IN ('pending', 'enrolled')",
        (offering_id,),
    ).fetchone()["cnt"]
    if cnt >= offering["capacity"]:
        flash("Course offering is at full capacity.", "warning")
        return redirect(url_for("web.courses"))

    try:
        cursor = db.execute(
            "INSERT INTO enrollments (student_id, offering_id, status) VALUES (?, ?, 'pending')",
            (user["id"], offering_id),
        )
        db.commit()
        log_audit(
            "ENROLLMENT_REQUESTED",
            "enrollment",
            cursor.lastrowid,
            f"Web request for offering {offering_id}",
            actor_id=user["id"],
            ip_address=request.remote_addr or "127.0.0.1",
        )
        flash("Enrollment request submitted.", "success")
    except sqlite3.IntegrityError:
        flash("You already have an enrollment record for this course.", "warning")

    return redirect(url_for("web.dashboard"))


@web_bp.route("/enrollments/<int:enrollment_id>/approve", methods=["POST"])
@roles_required("faculty", "admin")
def approve_enrollment_web(enrollment_id: int):
    """Approve a pending enrollment from dashboard with ownership check."""
    user = load_current_user()
    db = get_db()
    row = db.execute(
        """
        SELECT e.*, co.faculty_id
        FROM enrollments e
        JOIN course_offerings co ON co.id = e.offering_id
        WHERE e.id = ?
        """,
        (enrollment_id,),
    ).fetchone()
    if row is None or (user["role"] == "faculty" and row["faculty_id"] != user["id"]):
        flash("Unauthorized enrollment action.", "danger")
        return redirect(url_for("web.dashboard"))

    db.execute("UPDATE enrollments SET status = 'enrolled' WHERE id = ?", (enrollment_id,))
    db.commit()
    log_audit(
        "ENROLLMENT_APPROVED",
        "enrollment",
        enrollment_id,
        "Approved enrollment via web UI",
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash("Enrollment approved.", "success")
    return redirect(url_for("web.dashboard"))


@web_bp.route("/grades/<int:grade_id>/update", methods=["POST"])
@roles_required("faculty", "admin")
def update_grade_web(grade_id: int):
    """Update and optionally publish a student grade with range and ownership checks."""
    user = load_current_user()
    score = request.form.get("score", type=float)
    letter = (request.form.get("letter_grade") or "").strip()
    published = 1 if request.form.get("published") == "on" else 0
    if score is not None and (score < 0.0 or score > 100.0):
        flash("Score must be between 0 and 100.", "danger")
        return redirect(url_for("web.dashboard"))
    if letter and letter not in VALID_LETTERS:
        flash("Invalid letter grade.", "danger")
        return redirect(url_for("web.dashboard"))

    db = get_db()
    row = db.execute(
        """
        SELECT g.*, co.faculty_id
        FROM grades g
        JOIN enrollments e ON e.id = g.enrollment_id
        JOIN course_offerings co ON co.id = e.offering_id
        WHERE g.id = ?
        """,
        (grade_id,),
    ).fetchone()
    if row is None or (user["role"] == "faculty" and row["faculty_id"] != user["id"]):
        flash("Unauthorized grade modification.", "danger")
        return redirect(url_for("web.dashboard"))

    db.execute(
        "UPDATE grades SET score = ?, letter_grade = ?, published = ?, updated_by = ?, updated_at = datetime('now') WHERE id = ?",
        (score, letter, published, user["id"], grade_id),
    )
    db.commit()
    log_audit(
        "GRADE_UPDATED",
        "grade",
        grade_id,
        f"Web grade update score={score} letter={letter} published={published}",
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash("Grade saved.", "success")
    return redirect(url_for("web.dashboard"))


@web_bp.route("/profile/update", methods=["POST"])
@login_required
def update_profile_web():
    """Update own profile (CSRF-protected; strict allowlist)."""
    user = load_current_user()
    full_name = (request.form.get("full_name") or user["full_name"]).strip()
    email = (request.form.get("email") or user["email"]).strip().lower()
    db = get_db()
    db.execute("UPDATE users SET full_name = ?, email = ? WHERE id = ?", (full_name, email, user["id"]))
    db.commit()
    log_audit(
        "PROFILE_UPDATED",
        "user",
        user["id"],
        "Updated profile via web form",
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash("Profile updated.", "success")
    return redirect(url_for("web.dashboard"))


@web_bp.route("/admin/users/create", methods=["POST"])
@roles_required("admin")
def admin_create_user_web():
    """Create a new student or faculty account from the Admin panel."""
    admin_user = load_current_user()
    username = (request.form.get("username") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    full_name = (request.form.get("full_name") or "").strip()
    identifier_no = (request.form.get("identifier_no") or "").strip()
    role = (request.form.get("role") or "student").strip()

    if not all([username, email, password, full_name, identifier_no]) or role not in ("student", "faculty"):
        flash("All fields are required and role must be student or faculty.", "warning")
        return redirect(url_for("web.dashboard"))

    db = get_db()
    try:
        cursor = db.execute(
            """
            INSERT INTO users
                (username, email, password_hash, full_name, role, department_id, identifier_no)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (username, email, generate_password_hash(password), full_name, role, identifier_no),
        )
        db.commit()
    except sqlite3.IntegrityError:
        flash("Username, email, or identifier already exists.", "danger")
        return redirect(url_for("web.dashboard"))

    log_audit(
        "ADMIN_USER_CREATED",
        "user",
        cursor.lastrowid,
        f"Admin created {role} '{username}' via web panel",
        actor_id=admin_user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash(f"Added {role} '{full_name}' ({username}).", "success")
    return redirect(url_for("web.dashboard"))


@web_bp.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@roles_required("admin")
def admin_delete_user_web(user_id: int):
    """Remove a student or faculty account from the Admin panel."""
    admin_user = load_current_user()
    ok, msg = delete_user_account(user_id, admin_user["id"])
    if not ok:
        flash(msg, "warning")
        return redirect(url_for("web.dashboard"))
    log_audit(
        "ADMIN_USER_DELETED",
        "user",
        user_id,
        msg,
        actor_id=admin_user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash(msg, "info")
    return redirect(url_for("web.dashboard"))


@web_bp.route("/documents/upload", methods=["POST"])
@login_required
def upload_document_web():
    """Handle document upload with extension allowlist and UUID filename (VULN-08 mitigation)."""
    user = load_current_user()
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("Please choose a file to upload.", "warning")
        return redirect(url_for("web.dashboard"))

    safe_name = secure_filename(uploaded.filename) or "upload.bin"
    if not _is_allowed_upload(safe_name):
        flash("File type not allowed. Permitted: pdf, txt, png, jpg, jpeg, docx, csv.", "danger")
        return redirect(url_for("web.dashboard"))

    title = (request.form.get("title") or safe_name).strip()
    visibility = request.form.get("visibility", "private")
    if visibility not in ("private", "course", "public"):
        visibility = "private"

    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    target_path = upload_dir / f"{uuid4().hex}_{safe_name}"
    uploaded.save(str(target_path))

    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO documents (owner_id, title, filename, stored_path, mime_type, size_bytes, visibility)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            title,
            safe_name,
            str(target_path),
            uploaded.mimetype or "application/octet-stream",
            target_path.stat().st_size,
            visibility,
        ),
    )
    db.commit()
    log_audit(
        "DOCUMENT_UPLOADED",
        "document",
        cursor.lastrowid,
        f"Web upload {safe_name}",
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash("Document uploaded.", "success")
    return redirect(url_for("web.dashboard"))


@web_bp.route("/documents/<int:doc_id>/download")
@login_required
def download_document_web(doc_id: int):
    """Download an authorized document strictly as an attachment."""
    user = load_current_user()
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if doc is None:
        flash("Document not found.", "danger")
        return redirect(url_for("web.dashboard"))
    if not _can_access_document(user, doc):
        return "Forbidden", 403
    return send_file(doc["stored_path"], as_attachment=True, download_name=doc["filename"])


@web_bp.route("/documents/<int:doc_id>/view")
@login_required
def view_document_web(doc_id: int):
    """Serve authorized document safely without active HTML/SVG inline execution."""
    user = load_current_user()
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if doc is None:
        return "Document not found", 404
    if not _can_access_document(user, doc):
        return "Forbidden", 403
    return send_file(doc["stored_path"], as_attachment=True, download_name=doc["filename"])


@web_bp.route("/enrollments/<int:enrollment_id>/unenroll", methods=["POST"])
@login_required
def unenroll_web(enrollment_id: int):
    """Unenroll the current student (or admin) from a course."""
    user = load_current_user()
    db = get_db()
    row = db.execute("SELECT * FROM enrollments WHERE id = ?", (enrollment_id,)).fetchone()
    if row is None:
        flash("Enrollment not found.", "warning")
        return redirect(url_for("web.dashboard"))
    if user["role"] == "student" and row["student_id"] != user["id"]:
        return "Forbidden", 403
    if user["role"] == "faculty":
        return "Forbidden", 403

    db.execute("DELETE FROM enrollments WHERE id = ?", (enrollment_id,))
    db.commit()
    log_audit(
        "ENROLLMENT_REMOVED",
        "enrollment",
        enrollment_id,
        f"Web unenroll from offering {row['offering_id']}",
        actor_id=user["id"],
        ip_address=request.remote_addr or "127.0.0.1",
    )
    flash("Unenrolled from course.", "info")
    return redirect(url_for("web.dashboard"))
