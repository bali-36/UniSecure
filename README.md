# UniSecure – University Management Portal

## Project overview
UniSecure is an original multi-module university management portal built for **CY-351 – Web Application Security (Fall 2026)** at the National Cyber Security Academy (NCSA), Air University. It supports three roles (**Student**, **Faculty**, and **Administrator**) and is maintained in two tagged states:
- **`v1-vulnerable`** (`vulnerable` branch): fully functional application containing 10 deliberate, documented vulnerabilities and a 3-step chained exploit.
- **`v1-hardened`** (`hardened` branch): remediated application where all demonstrated attacks fail or are reduced to explicitly justified residual risk.

## Tech stack
- **Backend:** Python 3.12 + Flask 3.1.0 + PyJWT 2.10.1 + Werkzeug 3.1.3
- **Database:** SQLite (`instance/unisecure.db`, adapted from Phase 0 MySQL design for local execution without Docker/WSL)
- **Frontend:** HTML, CSS, JavaScript, Bootstrap 5
- **Testing & Analysis:** `pytest`, Postman, Burp Suite Community / OWASP ZAP, Microsoft Threat Modeling Tool (`TMT7`)

## Implemented modules (§6.2)
- Authentication, registration, and user profiles (session cookie + HS256 JWT)
- Student academic dashboard (enrollments, published grades, unenroll)
- Faculty course & gradebook management (enrollment approval, grade entry, course notices)
- Course catalog, search, add/remove course (Faculty/Admin), and enroll/unenroll (Student)
- Document vault (upload, visibility controls, download)
- Administration panel (user directory, add/remove student or faculty, role assignment, audit logs)
- Authenticated REST API (`/api/*`) and activity/audit logging (`audit_logs`)

## Branch & tag strategy
- `main`: initial documentation
- `vulnerable` / tag **`v1-vulnerable`**: Phase 2 complete vulnerable version
- `hardened` / tag **`v1-hardened`**: Phase 3/4 hardened version

## Run instructions (both tagged versions)

### 1. Initial environment setup (once)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
*(Optional: copy `.env.example` to `.env`; never commit `.env` or real secrets.)*

### 2. Run and test the Vulnerable Version (`v1-vulnerable`)
```powershell
git checkout v1-vulnerable
python -c "from database.init_db import init_db; init_db('instance/unisecure.db', 'instance/uploads', reset=True)"
pytest -v
python run.py
```
Open `http://127.0.0.1:5000` in your browser.

### 3. Run and test the Hardened Version (`v1-hardened`)
```powershell
git checkout v1-hardened
python -c "from database.init_db import init_db; init_db('instance/unisecure.db', 'instance/uploads', reset=True)"
pytest -v
python run.py
```
While `python run.py` is running on either version, you can run the automated dual-version demo script in a second terminal:
```powershell
python scripts/demo_dual_verification.py
```

### Seeded synthetic test accounts
- **Admin:** `admin` / `Admin@123`
- **Faculty:** `prof.ahmad` / `Faculty@123`, `prof.tariq` / `Faculty@123`
- **Student:** `bilal` / `Student@123`, `huraira` / `Student@123`, `huzaifa` / `Student@123`

## Documentation & artifacts (`docs/`)
- `docs/UniSecure_Phase1_Attack_Surface_Threat_Model_With_TMT.docx` — Phase 1 Attack-Surface & Threat Model
- `docs/Unisecure Threat Model.tm7` — Microsoft Threat Modeling Tool (`TMT7`) model (79 STRIDE threats)
- `docs/UniSecure_Phase2_Findings_Log.docx` — Phase 2 Structured Findings Log with PoC evidence
- `docs/UniSecure_Phase3_Hardened_Draft_Report.docx` — Phase 3 Hardened Draft Report
- `docs/UniSecure_Phase4_Final_Report.docx` — Phase 4 Final Report (all 12 required sections)

## Ethics and scope
Testing is restricted to the team's own local application and authorized synthetic test data. Do not test third-party production systems.

## Team
- **Team Lead:** Muhammad Bilal Badar (231285)
- **Member 2:** Abu Huraira (231257)
- **Member 3:** Huzaifa Asad (233642)
