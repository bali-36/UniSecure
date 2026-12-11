"""Functional, auth, role, database, and API verification tests for Phase 1 skeleton."""

import io
import sqlite3
import pytest

from app import create_app


@pytest.fixture()
def client(tmp_path):
    db_path = tmp_path / "test_unisecure.db"
    upload_dir = tmp_path / "uploads"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(db_path),
            "UPLOAD_FOLDER": str(upload_dir),
            "SECRET_KEY": "test-secret",
            "JWT_SECRET": "test-jwt-secret",
        }
    )
    with app.test_client() as test_client:
        yield test_client, db_path


def _api_login(client, username: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.get_json()
    return resp.get_json()["token"]


def test_health_and_seeded_database(client):
    test_client, db_path = client
    resp = test_client.get("/api/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"

    conn = sqlite3.connect(str(db_path))
    roles = {
        r[0]
        for r in conn.execute("SELECT DISTINCT role FROM users").fetchall()
    }
    conn.close()
    assert roles == {"student", "faculty", "admin"}


def test_authentication_lifecycle_web_and_api(client):
    test_client, _ = client

    # Unauthenticated API and Web checks
    assert test_client.get("/api/auth/me").status_code == 401
    assert test_client.get("/dashboard").status_code == 302

    # Invalid login
    bad = test_client.post("/api/auth/login", json={"username": "bilal", "password": "wrong"})
    assert bad.status_code == 401

    # Valid API login returns JWT + user profile
    token = _api_login(test_client, "bilal", "Student@123")
    me = test_client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.get_json()["user"]["role"] == "student"

    # Register a new student and avoid duplicate
    reg = test_client.post(
        "/api/auth/register",
        json={
            "username": "ayesha",
            "email": "ayesha@unisecure.local",
            "password": "Student@123",
            "full_name": "Ayesha Khan",
            "identifier_no": "239999",
        },
    )
    assert reg.status_code == 201
    assert reg.get_json()["user"]["role"] == "student"

    dup = test_client.post(
        "/api/auth/register",
        json={
            "username": "ayesha",
            "email": "ayesha@unisecure.local",
            "password": "Student@123",
            "full_name": "Ayesha Khan",
            "identifier_no": "239999",
        },
    )
    assert dup.status_code == 409


def test_role_boundaries_student_faculty_admin(client):
    test_client, _ = client

    student_token = _api_login(test_client, "bilal", "Student@123")
    faculty_token = _api_login(test_client, "prof.ahmad", "Faculty@123")
    admin_token = _api_login(test_client, "admin", "Admin@123")

    # Student can view own published grades (bilal id=4)
    own_grades = test_client.get(
        "/api/students/4/grades",
        headers={"Authorization": f"Bearer {student_token}"},
    )
    assert own_grades.status_code == 200
    assert len(own_grades.get_json()["grades"]) >= 1

    # Student blocked from grade update and admin user creation
    assert (
        test_client.patch(
            "/api/grades/1",
            json={"score": 100},
            headers={"Authorization": f"Bearer {student_token}"},
        ).status_code
        == 403
    )
    assert (
        test_client.get(
            "/api/admin/users",
            headers={"Authorization": f"Bearer {student_token}"},
        ).status_code
        == 403
    )

    # Faculty (prof.ahmad, id=2) can update grade_id=1 (CY-351), blocked on grade_id=2 (CS-301, prof.tariq)
    ok_grade = test_client.patch(
        "/api/grades/1",
        json={"score": 91.0, "letter_grade": "A", "published": True},
        headers={"Authorization": f"Bearer {faculty_token}"},
    )
    assert ok_grade.status_code == 200
    assert ok_grade.get_json()["grade"]["score"] == 91.0

    other_course_grade = test_client.patch(
        "/api/grades/2",
        json={"score": 95.0},
        headers={"Authorization": f"Bearer {faculty_token}"},
    )
    assert other_course_grade.status_code == 403

    # Admin can list users, update role, and inspect audit logs
    users_resp = test_client.get(
        "/api/admin/users",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert users_resp.status_code == 200
    assert len(users_resp.get_json()["users"]) >= 6

    role_resp = test_client.patch(
        "/api/admin/roles/6",
        json={"role": "faculty"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert role_resp.status_code == 200
    assert role_resp.get_json()["user"]["role"] == "faculty"

    audit_resp = test_client.get(
        "/api/admin/audit",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert audit_resp.status_code == 200
    assert any(a["action"] == "ADMIN_ROLE_UPDATED" for a in audit_resp.get_json()["audit_logs"])


def test_courses_enrollment_and_documents_flow(client):
    test_client, _ = client
    student_token = _api_login(test_client, "bilal", "Student@123")

    # Search courses
    courses = test_client.get(
        "/api/courses?q=CY-351",
        headers={"Authorization": f"Bearer {student_token}"},
    )
    assert courses.status_code == 200
    assert len(courses.get_json()["courses"]) == 1

    # Enroll in offering 2 (CY-320)
    enroll = test_client.post(
        "/api/enrollments",
        json={"offering_id": 2},
        headers={"Authorization": f"Bearer {student_token}"},
    )
    assert enroll.status_code == 201
    assert enroll.get_json()["enrollment"]["status"] == "pending"

    # Upload and retrieve document
    upload = test_client.post(
        "/api/documents",
        data={
            "title": "Lab 1 Notes",
            "visibility": "private",
            "file": (io.BytesIO(b"hello unisecure"), "notes.txt"),
        },
        content_type="multipart/form-data",
        headers={"Authorization": f"Bearer {student_token}"},
    )
    assert upload.status_code == 201
    doc_id = upload.get_json()["document"]["id"]

    download = test_client.get(
        f"/api/documents/{doc_id}",
        headers={"Authorization": f"Bearer {student_token}"},
    )
    assert download.status_code == 200
    assert b"hello unisecure" in download.data


def test_web_ui_login_and_dashboard_rendering(client):
    test_client, _ = client
    resp = test_client.post(
        "/login",
        data={"username": "admin", "password": "Admin@123"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"System Administrator" in resp.data
    assert b"Recent Audit Activity" in resp.data

    courses_page = test_client.get("/courses?q=CY-351")
    assert courses_page.status_code == 200
    assert b"Web Application Security" in courses_page.data
    assert b"Prof. Ahmad Nawaz" in courses_page.data


def test_admin_add_and_remove_student_and_faculty(client):
    test_client, _ = client

    # Sign in as admin via web UI
    login_r = test_client.post(
        "/login",
        data={"username": "admin", "password": "Admin@123"},
        follow_redirects=True,
    )
    assert login_r.status_code == 200
    assert b"Prof. Ahmad Nawaz" in login_r.data

    # Add a new student via Admin web panel
    add_stu = test_client.post(
        "/admin/users/create",
        data={
            "full_name": "Zainab Ali",
            "identifier_no": "239001",
            "username": "zainab",
            "email": "zainab@unisecure.local",
            "role": "student",
            "password": "Student@123",
        },
        follow_redirects=True,
    )
    assert add_stu.status_code == 200
    assert b"Zainab Ali" in add_stu.data

    # Add a new faculty via Admin web panel
    add_fac = test_client.post(
        "/admin/users/create",
        data={
            "full_name": "Dr. Kamran Raza",
            "identifier_no": "FAC-201",
            "username": "dr.kamran",
            "email": "kamran@unisecure.local",
            "role": "faculty",
            "password": "Faculty@123",
        },
        follow_redirects=True,
    )
    assert add_fac.status_code == 200
    assert b"Dr. Kamran Raza" in add_fac.data

    # Remove the added student (id=7) via Admin web panel
    del_stu = test_client.post("/admin/users/7/delete", follow_redirects=True)
    assert del_stu.status_code == 200
    assert b"Removed student account" in del_stu.data

    # Remove faculty (id=2, Prof. Ahmad Nawaz) via Admin API (verifies FK reassignment on course_offerings)
    admin_jwt = _api_login(test_client, "admin", "Admin@123")
    del_fac = test_client.delete(
        "/api/admin/users/2",
        headers={"Authorization": f"Bearer {admin_jwt}"},
    )
    assert del_fac.status_code == 200

    # Admin self-deletion / protected admin account is rejected
    del_admin = test_client.delete(
        "/api/admin/users/1",
        headers={"Authorization": f"Bearer {admin_jwt}"},
    )
    assert del_admin.status_code == 400


def test_course_add_remove_and_student_enroll_unenroll(client):
    test_client, _ = client

    # Faculty adds a course via web UI
    test_client.post("/login", data={"username": "prof.ahmad", "password": "Faculty@123"})
    add_c = test_client.post(
        "/courses/create",
        data={
            "code": "CY-360",
            "title": "Cloud Security",
            "semester": "Fall 2026",
            "capacity": "30",
            "credit_hours": "3",
            "schedule": "Fri 09:00-12:00",
            "description": "Cloud IAM and container hardening.",
        },
        follow_redirects=True,
    )
    assert add_c.status_code == 200
    assert b"CY-360" in add_c.data

    # Student enrolls and then unenrolls via web UI
    test_client.post("/login", data={"username": "bilal", "password": "Student@123"})
    enr_r = test_client.post(
        "/enrollments/request",
        data={"offering_id": 4},
        follow_redirects=True,
    )
    assert enr_r.status_code == 200
    assert b"CY-360" in enr_r.data

    # Verify via API and unenroll via API + Web
    stu_jwt = _api_login(test_client, "bilal", "Student@123")
    enr_list = test_client.get("/api/enrollments", headers={"Authorization": f"Bearer {stu_jwt}"}).get_json()["enrollments"]
    cy360_enr = [e for e in enr_list if e["course_code"] == "CY-360"][0]

    unenr = test_client.post(f"/enrollments/{cy360_enr['id']}/unenroll", follow_redirects=True)
    assert unenr.status_code == 200
    assert b"Unenrolled from course" in unenr.data

    # Admin adds & removes a course via API
    admin_jwt = _api_login(test_client, "admin", "Admin@123")
    api_add = test_client.post(
        "/api/courses",
        json={"code": "CY-399", "title": "Security Operations", "faculty_id": 2},
        headers={"Authorization": f"Bearer {admin_jwt}"},
    )
    assert api_add.status_code == 201
    off_id = api_add.get_json()["offering_id"]

    api_del = test_client.delete(
        f"/api/courses/{off_id}",
        headers={"Authorization": f"Bearer {admin_jwt}"},
    )
    assert api_del.status_code == 200

    # Faculty removes CY-360 via web UI
    test_client.post("/login", data={"username": "prof.ahmad", "password": "Faculty@123"})
    rem_c = test_client.post("/courses/4/delete", follow_redirects=True)
    assert rem_c.status_code == 200
    assert b"Removed course CY-360" in rem_c.data
