# Student Result Analyzer & Marksheet Generator

![Student Result Analyzer - admin dashboard, bulk delete and student marksheet](docs/project-preview.png)

*Screenshots use made-up demo data.*

<div align="center">

# Employee Management System

<img src="images/project.png" alt="Project Screenshot" width="800">

</div>

A two-part result-management system:

| Part | File | What it is |
|---|---|---|
| **Admin Server** | `admin_server.py` | Flask web portal for administrators (students, subjects, marks, analytics, branding, security). Port **5000**. |
| **Student Server** | `student_server.py` | Flask web portal students open in any browser (also installable on phones as a home-screen app / PWA). Port **5001**. |
| **Student Desktop App** | `student_app.py` | Native Windows window (pywebview → `.exe`) that connects to the server, so it always shows live data. |
| **Shared database layer** | `db_common.py` | SQLite schema, settings, grading engine and marksheet calculation used by all of the above. |

## Features

- Marksheet shows **Total Marks + Percentage + SGPA + CGPA** for every student.
- Marksheet with a branded **A4** background (opacity + *Fill / Fit* size configurable by the admin); identical on screen, print and Save-as-PDF.
- Forgot-password needs Student ID, mother's name and seat number.
- Student login → identity check (seat number + mother's name) → marksheet.
- Admin: students / subjects / marks CRUD, CSV/Excel bulk upload, duplicate Student-ID / Seat-No prevention, searchable **Reset Student Password**, IP allow-listing, result analyzer.
- **Bulk delete** on Students, **Subjects** and **Marks Entry**: tick rows (or "select all visible" after searching) and delete them in one click. Marks Entry also has *Bulk Delete by Subject / Student* to clear every mark for a subject and/or student, not just the rows on screen.
- Marks are validated on the server as well as in the form (internal 0-40, university 0-60), including CSV imports.
- Student desktop `.exe` needs **no rebuild** for admin-side changes — it loads everything live from the server.

## Quick start

Requires **Python 3.8+**.

```bash
git clone https://github.com/<your-username>/student-result-analyzer.git
cd student-result-analyzer
```

```bash
pip install -r requirements.txt

python admin_server.py      # Admin   → http://127.0.0.1:5000/secure-admin-portal/login
python student_server.py    # Student → http://127.0.0.1:5001/
```

Windows users can double-click `run_admin_server.bat` and `run_student_server.bat`.

**First login:** username `admin`, password `admin123` — **change it immediately** in Admin → Settings → Admin Account.
The private admin URL is also written to `data/ADMIN_URL.txt` on startup.

The SQLite database and local config are created automatically in `data/` on first run
(override the location with the `SRA_DATA_DIR` environment variable).

## Grading rules (`db_common.py`)

Marks per subject = internal (max 40) + university (max 60) = /100.

| Total | Grade | Points |
|---|---|---|
| ≥ 90 | O | 10 |
| ≥ 80 | A+ | 9 |
| ≥ 70 | A | 8 |
| ≥ 60 | B+ | 7 |
| ≥ 55 | B | 6 |
| ≥ 40 | C | 5 |
| < 40 | F | 0 (fail) |

- **SGPA** = credit-weighted grade points for the student's *current* semester.
- **CGPA** = credit-weighted grade points across *every* semester with recorded marks.
- Subjects whose marks are not entered yet are excluded (not counted as a fail); a student with no marks is `PENDING`.

> The cut-offs live in `_GRADE_BANDS` at the top of the grading section of `db_common.py` — adjust them to match your institution's policy.

## Student desktop app (.exe)

```bash
pip install -r requirements.txt -r requirements-desktop.txt
pyinstaller --onefile --noconsole --name StudentPortal --icon icon.ico --collect-all pythonnet --collect-all clr_loader student_app.py   # or run build_student_exe.bat
```

The app loads Windows' built-in .NET Framework runtime itself. If .NET can't be used on a PC (see *Troubleshooting*), it uses Qt if installed, otherwise opens an Edge/Chrome app-style window (no address bar), and only as a last resort your normal browser.

**Troubleshooting - "Failed to create a .NET runtime"**: pythonnet doesn't support every Python version. Use **Python 3.11, 3.12 or 3.13 (64-bit)** with `pythonnet>=3.0.5` (check with `python --version`; Python 3.14 is not supported by pythonnet 3.0.5). Or skip .NET entirely: `pip install pywebview[qt] PyQt6 PyQt6-WebEngine qtpy`.

The `.exe` icon is taken from `icon.ico` (a navy-and-gold graduation cap) - replace that file with your own `.ico` to rebrand it before building.

On first launch the app asks for the server address (e.g. `192.168.1.42:5001`), remembers it, and shows a ⚙ button to change it later.
It needs network access to the server every time it opens (that is what keeps it always up to date).

## Deployment & security notes

- Admin and Student servers use Flask's built-in server — fine for a trusted LAN. For anything wider, put them behind a production WSGI server (gunicorn/waitress) and **HTTPS** (reverse proxy with a real certificate).
- Restrict admin access by IP in Admin → Settings → *Admin IP Restriction* (or `data/config.txt`).
- Never commit `data/`, `*.db`, `config.txt` or `ADMIN_URL.txt` — they hold real student data and access details (already in `.gitignore`).
- The Admin server and Student server each use their own named session cookie (`sra_admin_session` / `sra_student_session`). This matters if you ever open both in the same browser on the same machine/IP: browsers scope cookies by hostname only, not by port, so without distinct names one login would silently log the other one out.

## Known limitations

- Change the default passwords (`admin123`, `student123`). There is no limit on login attempts.
- Forgot-password relies on details that classmates may know; use admin reset if that is a concern.
- Installing as a full PWA needs HTTPS; over plain HTTP, *Add to Home screen* only creates a shortcut.
- The *Academic Year* dropdowns in the admin forms are not saved yet.
- A student shows PASS/FAIL from the subjects entered so far, even if others are still pending.
- Sessions end when a server restarts.
- Behind your own reverse proxy, set `TRUST_PROXY=1` so IP restriction sees the real client address, and make sure the proxy passes the original `Host` header.

## Look & feel

Both apps share one "Classic Institutional" theme — navy (`#1b3a66`) + antique gold (`#b8912f`) on clean white/light-gray surfaces — defined as CSS custom properties at the top of `ADMIN_CSS` in `admin_server.py` and `CSS` in `student_app.py`. Change the theme by editing the `:root{ … }` color variables in those two places; everything else (buttons, cards, badges, the sidebar, the marksheet) derives from them.
