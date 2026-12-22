"""
db_common.py — shared database layer for the Student Result Analyzer /
Marksheet Generator project (admin_server.py, student_app.py,
student_server.py all import this as `db_mod`).

Holds the SQLite schema, settings, grading engine and marksheet
calculation. Grade cut-offs are in _GRADE_BANDS below; adjust them to match
your institution's grading policy.
"""
import os
import sqlite3

# ── Storage location ────────────────────────────────────────────────────
# Project-local by default: everything (database, config, ADMIN_URL.txt)
# lives in a `data/` folder next to this file, so the whole project is
# portable — copy/zip the folder and the database travels with it.
# Override with the SRA_DATA_DIR environment variable if you want the data
# somewhere else (e.g. a backed-up drive).
import sys
if os.environ.get("SRA_DATA_DIR"):
    APP_DIR = os.path.abspath(os.environ["SRA_DATA_DIR"])
else:
    _base = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) \
            else os.path.dirname(os.path.abspath(__file__))
    APP_DIR = os.path.join(_base, "data")

DB_PATH = os.path.join(APP_DIR, "student_results.db")

DEFAULT_ADMIN_USER = "admin"
DEFAULT_ADMIN_PASS = "admin123"   # ⚠️ change this after first login


# ── Connection ───────────────────────────────────────────────────────────
def get_connection():
    os.makedirs(APP_DIR, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db():
    """Creates every table if missing, and seeds the default admin login
    the FIRST time only (INSERT OR IGNORE — safe to call on every startup,
    exactly how admin_server.py and student_server.py already call it)."""
    con = get_connection()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS settings(
        key   TEXT PRIMARY KEY,
        value TEXT
    );

    CREATE TABLE IF NOT EXISTS admins(
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS students(
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id    TEXT UNIQUE NOT NULL,
        seat_no       TEXT,
        full_name     TEXT NOT NULL,
        mother_name   TEXT,
        course        TEXT NOT NULL,
        semester      INTEGER NOT NULL DEFAULT 1,
        email         TEXT,
        password_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS subjects(
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        course   TEXT NOT NULL,
        semester INTEGER NOT NULL,
        sub_code TEXT NOT NULL,
        sub_name TEXT NOT NULL,
        credits  REAL NOT NULL DEFAULT 4,
        UNIQUE(course, semester, sub_code)
    );

    CREATE TABLE IF NOT EXISTS marks(
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id       INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
        subject_id       INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
        internal_marks   REAL NOT NULL DEFAULT 0,   -- out of 40
        university_marks REAL NOT NULL DEFAULT 0,   -- out of 60
        UNIQUE(student_id, subject_id)
    );

    CREATE TABLE IF NOT EXISTS password_changes(
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        student_pk  INTEGER,
        student_id  TEXT,
        full_name   TEXT,
        ip_address  TEXT,
        changed_at  TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_marks_student   ON marks(student_id);
    CREATE INDEX IF NOT EXISTS idx_marks_subject    ON marks(subject_id);
    CREATE INDEX IF NOT EXISTS idx_subjects_course  ON subjects(course, semester);
    CREATE INDEX IF NOT EXISTS idx_students_course  ON students(course);
    """)

    from werkzeug.security import generate_password_hash
    con.execute(
        "INSERT OR IGNORE INTO admins(username, password_hash) VALUES(?,?)",
        (DEFAULT_ADMIN_USER, generate_password_hash(DEFAULT_ADMIN_PASS)),
    )
    con.commit()
    con.close()


# ── Generic settings (key/value) ────────────────────────────────────────
def get_setting(con, key, default=None):
    row = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row is not None else default


def set_setting(con, key, value):
    con.execute("""
        INSERT INTO settings(key, value) VALUES(?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
    """, (key, value))
    con.commit()


# ── Grading engine ───────────────────────────────────────────────────────
# 10-point scale, O/A+/A/B+/B/C/F — matches the grade_dist letters already
# used in admin_server.py's dashboard. Total is out of 100 per subject
# (internal max 40 + university max 60, per the existing marks-entry form).
# Adjust the cutoffs below if your institution's policy differs.
_GRADE_BANDS = [
    (90, "O",  10),
    (80, "A+", 9),
    (70, "A",  8),
    (60, "B+", 7),
    (55, "B",  6),
    (40, "C",  5),
]

def _clean(v):
    """34.0 -> 34, 34.5 stays 34.5 (marks are stored as REAL so half marks work)."""
    try:
        return int(v) if float(v) == int(v) else round(float(v), 2)
    except (TypeError, ValueError):
        return v


def _grade_and_points(total_out_of_100):
    for cutoff, letter, points in _GRADE_BANDS:
        if total_out_of_100 >= cutoff:
            return letter, points
    return "F", 0


# ── Marksheet calculation ───────────────────────────────────────────────
def compute_marksheet(con, student_pk):
    """Builds the full marksheet payload for one student: subjects, totals,
    percentage, SGPA and CGPA.

    - subjects / total_marks / max_marks / percentage / result: the
      student's CURRENT semester only (their students.semester value),
      counting only subjects whose marks have actually been entered
      ("pending_subjects" says how many haven't) — what a normal
      semester-end statement of marks shows.
    - sgpa: current semester's credit-weighted grade point average.
    - cgpa: cumulative credit-weighted GPA across every semester this
      student has any marks recorded for (including the current one).
    """
    student = con.execute(
        "SELECT * FROM students WHERE id=?", (student_pk,)
    ).fetchone()
    if not student:
        return {"subjects": [], "total_marks": 0, "max_marks": 0,
                "percentage": 0, "sgpa": 0, "cgpa": 0, "result": "PENDING"}

    cur_sem = student["semester"]
    course  = student["course"]

    rows = con.execute("""
        SELECT sub.sub_code, sub.sub_name, sub.semester, sub.credits,
               m.id AS mark_id,
               COALESCE(m.internal_marks, 0)   AS internal_marks,
               COALESCE(m.university_marks, 0) AS university_marks
        FROM subjects sub
        LEFT JOIN marks m ON m.subject_id = sub.id AND m.student_id = ?
        WHERE sub.course = ? AND sub.semester = ?
        ORDER BY sub.sub_code
    """, (student_pk, course, cur_sem)).fetchall()

    subjects, total_marks, max_marks = [], 0, 0
    sem_points, sem_credits, any_fail = 0.0, 0.0, False
    pending = 0

    for r in rows:
        if r["mark_id"] is None:
            # Marks not entered yet for this subject — don't count it as a
            # 0/100 fail; it simply isn't part of the result until entered.
            pending += 1
            continue
        tot = (r["internal_marks"] or 0) + (r["university_marks"] or 0)
        grade, gp = _grade_and_points(tot)
        credits = r["credits"] or 0
        subjects.append({
            "sub_code": r["sub_code"], "sub_name": r["sub_name"],
            "sem": r["semester"], "credits": _clean(credits),
            "int": _clean(r["internal_marks"]), "uex": _clean(r["university_marks"]),
            "tot": _clean(tot), "grade": grade, "gpa": gp,
        })
        total_marks += tot
        max_marks   += 100
        sem_points  += gp * credits
        sem_credits += credits
        if grade == "F":
            any_fail = True

    percentage = round(total_marks / max_marks * 100, 2) if max_marks else 0
    sgpa = round(sem_points / sem_credits, 2) if sem_credits else 0

    cum_rows = con.execute("""
        SELECT sub.credits, m.internal_marks, m.university_marks
        FROM marks m JOIN subjects sub ON sub.id = m.subject_id
        WHERE m.student_id = ?
    """, (student_pk,)).fetchall()
    cum_points = cum_credits = 0.0
    for r in cum_rows:
        tot = (r["internal_marks"] or 0) + (r["university_marks"] or 0)
        _, gp = _grade_and_points(tot)
        c = r["credits"] or 0
        cum_points  += gp * c
        cum_credits += c
    cgpa = round(cum_points / cum_credits, 2) if cum_credits else 0

    result = "PENDING" if not subjects else ("FAIL" if any_fail else "PASS")

    return {
        "subjects": subjects, "total_marks": _clean(total_marks), "max_marks": max_marks,
        "percentage": percentage, "sgpa": sgpa, "cgpa": cgpa, "result": result,
        "pending_subjects": pending,
    }
