"""Phase 3 hardening verification: proves all Phase 2 attacks now fail."""

import io
import json
import re
import urllib.parse
from pathlib import Path

import pytest

from app import create_app
from app.services.auth_service import reset_rate_limiter

EVIDENCE_OUT = Path(
    r"C:\Users\bhuttah\.gemini\antigravity\brain\45060513-b466-4b9a-bbe9-58d732a2fafa\scratch\phase3_hardened_evidence.json"
)


@pytest.fixture()
def hardened_client(tmp_path):
    reset_rate_limiter()
    db_path = tmp_path / "phase3_hardened.db"
    upload_dir = tmp_path / "uploads"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(db_path),
            "UPLOAD_FOLDER": str(upload_dir),
            "SECRET_KEY": "hardened-test-secret-key-9f8e7d6c5b4a",
            "JWT_SECRET": "hardened-test-jwt-secret-1a2b3c4d5e6f",
        }
    )
    with app.test_client() as client:
        yield client


def _login(client, username: str, password: str) -> str:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.get_json()
    return r.get_json()["token"]


def _get_csrf(client, path: str = "/login") -> str:
    r = client.get(path)
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.data.decode("utf-8"))
    assert m
    return m.group(1)


def test_all_phase2_attacks_defeated_on_hardened(hardened_client):
    ev = {}

    # VULN-01: JWT revoked on logout
    stu_jwt = _login(hardened_client, "bilal", "Student@123")
    logout_r = hardened_client.post("/api/auth/logout", headers={"Authorization": f"Bearer {stu_jwt}"})
    replay_r = hardened_client.get("/api/auth/me", headers={"Authorization": f"Bearer {stu_jwt}"})
    assert logout_r.status_code == 200
    assert replay_r.status_code == 401
    ev["VULN-01"] = {"logout_status": logout_r.status_code, "replay_status": replay_r.status_code}

    # Re-login fresh tokens for remaining checks
    stu_jwt = _login(hardened_client, "bilal", "Student@123")
    huraira_jwt = _login(hardened_client, "huraira", "Student@123")
    fac_jwt = _login(hardened_client, "prof.ahmad", "Faculty@123")

    # VULN-02: Horizontal BOLA/IDOR blocked on grades & private docs
    bola_grades = hardened_client.get("/api/students/4/grades", headers={"Authorization": f"Bearer {huraira_jwt}"})
    bola_doc = hardened_client.get("/api/documents/2", headers={"Authorization": f"Bearer {huraira_jwt}"})
    assert bola_grades.status_code == 403
    assert bola_doc.status_code == 403
    ev["VULN-02"] = {"grades_status": bola_grades.status_code, "doc_status": bola_doc.status_code}

    # VULN-03: BFLA blocked on admin audit & enrollment status transition
    audit_r = hardened_client.get("/api/admin/audit", headers={"Authorization": f"Bearer {stu_jwt}"})
    enr_status_r = hardened_client.patch(
        "/api/enrollments/4/status",
        json={"status": "enrolled"},
        headers={"Authorization": f"Bearer {stu_jwt}"},
    )
    assert audit_r.status_code == 403
    assert enr_status_r.status_code == 403
    ev["VULN-03"] = {"audit_status": audit_r.status_code, "enroll_status_patch": enr_status_r.status_code}

    # VULN-04: SQL Injection parameterized (0 rows leaked)
    sqli_payload = "ZZZ%' UNION SELECT 1,username,password_hash,3,role,'SQLI',1,'SQLI','SQLI',1,full_name,email FROM users--"
    sqli_r = hardened_client.get(
        f"/api/courses?q={urllib.parse.quote(sqli_payload)}",
        headers={"Authorization": f"Bearer {stu_jwt}"},
    )
    assert sqli_r.status_code == 200
    assert sqli_r.get_json()["courses"] == []
    ev["VULN-04"] = {"status": sqli_r.status_code, "returned_rows": len(sqli_r.get_json()["courses"])}

    # VULN-05: Stored XSS auto-escaped + CSP header present
    xss_payload = "<script>alert('XSS-CY351')</script>Week 12 Notice"
    notice_r = hardened_client.post(
        "/api/courses/1/notice",
        json={"notice_board": xss_payload},
        headers={"Authorization": f"Bearer {fac_jwt}"},
    )
    assert notice_r.status_code == 200
    csrf = _get_csrf(hardened_client, "/login")
    hardened_client.post("/login", data={"csrf_token": csrf, "username": "bilal", "password": "Student@123"})
    dash_r = hardened_client.get("/dashboard")
    assert dash_r.status_code == 200
    assert b"<script>alert('XSS-CY351')</script>" not in dash_r.data
    assert b"&lt;script&gt;" in dash_r.data
    assert "script-src 'self'" in dash_r.headers.get("Content-Security-Policy", "")
    ev["VULN-05"] = {
        "raw_script_present": False,
        "escaped_present": True,
        "csp": dash_r.headers.get("Content-Security-Policy"),
    }

    # VULN-06: CSRF rejected without valid token
    csrf_attack = hardened_client.post(
        "/profile/update",
        data={"full_name": "Bilal CSRF", "email": "csrf-pwned@evil.example"},
        headers={"Origin": "https://evil.example"},
    )
    assert csrf_attack.status_code == 403
    ev["VULN-06"] = {"csrf_attack_status": csrf_attack.status_code}

    # VULN-07: CORS rejects untrusted Origin
    cors_r = hardened_client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {stu_jwt}", "Origin": "https://attacker.example"},
    )
    assert cors_r.status_code == 200
    assert cors_r.headers.get("Access-Control-Allow-Origin") is None
    assert cors_r.headers.get("Access-Control-Allow-Credentials") is None
    ev["VULN-07"] = {
        "status": cors_r.status_code,
        "acao": cors_r.headers.get("Access-Control-Allow-Origin"),
        "acac": cors_r.headers.get("Access-Control-Allow-Credentials"),
    }

    # VULN-08: HTML upload rejected (400) + safe txt forced attachment
    html_up = hardened_client.post(
        "/api/documents",
        data={"title": "Malicious HTML", "file": (io.BytesIO(b"<script>alert(1)</script>"), "poc.html")},
        content_type="multipart/form-data",
        headers={"Authorization": f"Bearer {stu_jwt}"},
    )
    assert html_up.status_code == 400
    txt_up = hardened_client.post(
        "/api/documents",
        data={"title": "Safe Notes", "file": (io.BytesIO(b"safe text"), "safe.txt")},
        content_type="multipart/form-data",
        headers={"Authorization": f"Bearer {stu_jwt}"},
    )
    assert txt_up.status_code == 201
    doc_id = txt_up.get_json()["document"]["id"]
    dl_r = hardened_client.get(f"/api/documents/{doc_id}?inline=1", headers={"Authorization": f"Bearer {stu_jwt}"})
    assert dl_r.status_code == 200
    assert "attachment" in dl_r.headers.get("Content-Disposition", "")
    assert dl_r.headers.get("X-Content-Type-Options") == "nosniff"
    ev["VULN-08"] = {
        "html_upload_status": html_up.status_code,
        "safe_download_disposition": dl_r.headers.get("Content-Disposition"),
        "nosniff": dl_r.headers.get("X-Content-Type-Options"),
    }

    # VULN-09: password_hash hidden + mass assignment blocked
    prof_get = hardened_client.get("/api/profile", headers={"Authorization": f"Bearer {huraira_jwt}"})
    assert prof_get.status_code == 200
    assert "password_hash" not in prof_get.get_json()["profile"]
    prof_patch = hardened_client.patch(
        "/api/profile",
        json={"role": "admin"},
        headers={"Authorization": f"Bearer {huraira_jwt}"},
    )
    assert prof_patch.status_code == 403
    ev["VULN-09"] = {
        "password_hash_exposed": False,
        "mass_assignment_status": prof_patch.status_code,
    }

    # VULN-10 + Chain: student forced pending + out-of-bounds grade rejected
    biz_r = hardened_client.post(
        "/api/enrollments",
        json={"offering_id": 2, "status": "enrolled"},
        headers={"Authorization": f"Bearer {stu_jwt}"},
    )
    assert biz_r.status_code == 201
    assert biz_r.get_json()["enrollment"]["status"] == "pending"

    admin_jwt = _login(hardened_client, "admin", "Admin@123")
    oob_grade = hardened_client.patch(
        "/api/grades/2",
        json={"score": 150.0, "letter_grade": "A+", "published": True},
        headers={"Authorization": f"Bearer {admin_jwt}"},
    )
    assert oob_grade.status_code == 400
    chain_grade_as_huraira = hardened_client.patch(
        "/api/grades/2",
        json={"score": 150.0, "letter_grade": "A+", "published": True},
        headers={"Authorization": f"Bearer {huraira_jwt}"},
    )
    assert chain_grade_as_huraira.status_code == 403
    ev["VULN-10_AND_CHAIN"] = {
        "enroll_forced_status": biz_r.get_json()["enrollment"]["status"],
        "oob_grade_admin_status": oob_grade.status_code,
        "chain_grade_huraira_status": chain_grade_as_huraira.status_code,
    }

    # Rate limiting check (10 failed logins -> 11th returns 429)
    reset_rate_limiter()
    statuses = []
    for _ in range(11):
        r = hardened_client.post("/api/auth/login", json={"username": "bilal", "password": "wrong"})
        statuses.append(r.status_code)
    assert statuses[-1] == 429
    ev["RATE_LIMIT"] = {"attempt_10": statuses[9], "attempt_11": statuses[10]}

    EVIDENCE_OUT.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_OUT.write_text(json.dumps(ev, indent=2), encoding="utf-8")
