"""
================================================================================
 STUDENT RESULT ANALYZER  —  Admin HTTP Server  (admin_server.py)
--------------------------------------------------------------------------------
 Run:
     pip install flask werkzeug openpyxl
     python admin_server.py

 Then open the URL printed in the terminal (default http://127.0.0.1:5000)
 Default admin login:  admin / admin123

 IP restriction: only whitelisted IPs can reach the admin portal.
 Set ADMIN_ALLOWED_IPS in config.txt, or configure live from Admin → Settings.
================================================================================
"""
import os, io, csv, base64, secrets, sqlite3, ipaddress
from html import escape
from urllib.parse import urlsplit, urlencode
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import (Flask, jsonify, request, redirect, url_for, session,
                   Response, abort, g, make_response)
import db_common as db_mod

try:
    from openpyxl import load_workbook
except ImportError:
    load_workbook = None

# ── Config ──────────────────────────────────────────────────────────────────
ADMIN_PREFIX = "/secure-admin-portal"
CONFIG_PATH  = os.path.join(db_mod.APP_DIR, "config.txt")

def _load_config():
    if not os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "w") as f:
                f.write(
                    "# Admin Server config\n"
                    "# ADMIN_ALLOWED_IPS=127.0.0.1,192.168.1.0/24\n"
                )
        except Exception: pass
        return
    try:
        with open(CONFIG_PATH) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line: continue
                k, v = line.split("=", 1)
                k = k.strip(); v = v.strip().strip('"').strip("'")
                if k and v and not os.environ.get(k):
                    os.environ[k] = v
    except Exception as e:
        print(f"[config.txt] {e}")

_load_config()

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
# Give the Admin server its own session-cookie name. Without this, both the
# Admin server and the Student server use Flask's default cookie name
# ("session"). Browser cookies are scoped by hostname only — NOT by port —
# so when both servers are open in the same browser on the same machine/IP,
# logging into one silently overwrites the other's cookie and the first one
# gets "logged out" on its next request. A distinct name keeps the two
# sessions completely separate even when both run on the same host.
app.config["SESSION_COOKIE_NAME"] = "sra_admin_session"
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

@app.before_request
def _same_origin_posts():
    """Reject form posts sent from another website or port (CSRF)."""
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and urlsplit(origin).netloc != request.host:
        abort(403)

# ── DB helpers ──────────────────────────────────────────────────────────────
def db():
    if "db" not in g:
        g.db = db_mod.get_connection()
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

# ── Admin IP guard ──────────────────────────────────────────────────────────
def _client_ip():
    # X-Forwarded-For is set by the client, so anyone could fake "127.0.0.1".
    # Trust it only when you really run behind your own reverse proxy
    # (set TRUST_PROXY=1). The LAST entry is the one your proxy added.
    if os.environ.get("TRUST_PROXY") == "1":
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[-1].strip()
    return request.remote_addr or ""

def _allowed_entries():
    raw = (db_mod.get_setting(db(), "admin_allowed_ips") or "").strip()
    if not raw: raw = os.environ.get("ADMIN_ALLOWED_IPS", "").strip()
    if not raw: raw = "127.0.0.1,::1"
    return [x.strip() for x in raw.split(",") if x.strip()]

def admin_ip_allowed():
    try: ip = ipaddress.ip_address(_client_ip())
    except ValueError: return False
    for entry in _allowed_entries():
        try:
            if "/" in entry:
                if ip in ipaddress.ip_network(entry, strict=False): return True
            else:
                if ip == ipaddress.ip_address(entry): return True
        except ValueError: continue
    return False

@app.before_request
def _guard():
    p = request.path or ""
    if p.startswith(ADMIN_PREFIX) and not p.startswith(ADMIN_PREFIX + "/static"):
        if not admin_ip_allowed():
            html = f"""<!doctype html><html><head><meta charset="utf-8">
            <title>Access Restricted</title>
            <style>body{{margin:0;font-family:'Inter',system-ui,sans-serif;
              background:linear-gradient(160deg,#0f2340,#1b3a66);color:#1a2233;
              min-height:100vh;display:flex;align-items:center;justify-content:center}}
            .box{{max-width:520px;background:#fff;border:1px solid #dfe5ee;
              border-top:4px solid #b8912f;
              padding:36px;border-radius:14px;text-align:center;
              box-shadow:0 24px 60px rgba(0,0,0,.35)}}
            h1{{margin:0 0 10px;font-size:22px;color:#15305a}}
            code{{background:#eef2f8;padding:3px 10px;border-radius:6px;color:#1b3a66;font-size:13px}}
            p{{color:#5b6778;line-height:1.6;font-size:14.5px}}</style></head>
            <body><div class="box">
              <h1>🔒 Access Restricted</h1>
              <p>The admin portal is locked to the organisation's network.<br>
                 Your IP <code>{_client_ip() or 'unknown'}</code> is not on the allowlist.</p>
              <p style="color:#8a94a6;font-size:13px">Sign in from the office workstation
                 or update <code>ADMIN_ALLOWED_IPS</code>.</p>
            </div></body></html>"""
            return make_response(html, 403)

def h(v):
    """HTML-escape any value before putting it into a page."""
    return escape("" if v is None else str(v))

def _jsq(v):
    """Quote a value for onclick="fn('...')": escape for JS, then for HTML."""
    v = str(v if v is not None else "").replace("\\", "\\\\").replace("'", "\\'")
    return escape(v.replace("\r", " ").replace("\n", " "), quote=False).replace('"', "&quot;")

def _script_json(obj):
    """JSON that is safe to embed inside a <script> block."""
    import json
    return json.dumps(obj).replace("<", "\\u003c")

def _csv_safe(v):
    """Stop spreadsheet programs from running exported text as a formula."""
    v = str(v)
    return "'" + v if v.startswith(("=", "+", "-", "@")) else v

def _to_int(v, default):
    try: return int(v)
    except (TypeError, ValueError): return default

def admin_required(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("admin_id"): return redirect(url_for("admin_login"))
        return f(*a, **k)
    return w

# ── Asset routes ─────────────────────────────────────────────────────────────
@app.route("/asset/logo")
def asset_logo():
    b64 = db_mod.get_setting(db(), "logo_b64"); mime = db_mod.get_setting(db(), "logo_mime") or "image/png"
    if not b64: abort(404)
    return Response(base64.b64decode(b64), mimetype=mime)

@app.route("/asset/bg")
def asset_bg():
    b64 = db_mod.get_setting(db(), "bg_b64"); mime = db_mod.get_setting(db(), "bg_mime") or "image/png"
    if not b64: abort(404)
    return Response(base64.b64decode(b64), mimetype=mime)

# ── Auth ─────────────────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/login", methods=["GET", "POST"])
def admin_login():
    error = ""
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        row = db().execute("SELECT * FROM admins WHERE username=?", (u,)).fetchone()
        if row and check_password_hash(row["password_hash"], p):
            session.clear()
            session["admin_id"]   = row["id"]
            session["admin_user"] = row["username"]
            return redirect(url_for("admin_dashboard"))
        error = "Invalid credentials."
    return render_admin("login", error=error)

@app.route(f"{ADMIN_PREFIX}/logout")
def admin_logout():
    session.clear(); return redirect(url_for("admin_login"))

# ── Dashboard ────────────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/")
@admin_required
def admin_dashboard():
    stats = {
        "students":    db().execute("SELECT COUNT(*) c FROM students").fetchone()["c"],
        "subjects":    db().execute("SELECT COUNT(*) c FROM subjects").fetchone()["c"],
        "marks":       db().execute("SELECT COUNT(*) c FROM marks").fetchone()["c"],
        "pwd_changes": db().execute("SELECT COUNT(*) c FROM password_changes").fetchone()["c"],
    }
    pass_n = fail_n = 0; by_course = {}
    for s in db().execute("SELECT * FROM students").fetchall():
        sh = db_mod.compute_marksheet(db(), s["id"])
        if not sh["subjects"]: continue
        if sh["result"] == "PASS": pass_n += 1
        else: fail_n += 1
        by_course.setdefault(s["course"], {"pass":0,"fail":0,"avg":[]})
        by_course[s["course"]]["pass" if sh["result"]=="PASS" else "fail"] += 1
        by_course[s["course"]]["avg"].append(sh["percentage"])
    course_summary = [{"course":c,"pass":v["pass"],"fail":v["fail"],
        "avg":round(sum(v["avg"])/len(v["avg"]),2) if v["avg"] else 0}
        for c,v in by_course.items()]
    toppers = []
    for sub in db().execute("SELECT * FROM subjects").fetchall():
        top = db().execute("""SELECT st.full_name, st.student_id,
            (m.internal_marks+m.university_marks) AS tot
            FROM marks m JOIN students st ON st.id=m.student_id
            WHERE m.subject_id=? ORDER BY tot DESC LIMIT 1""", (sub["id"],)).fetchone()
        if top: toppers.append({"sub_code":sub["sub_code"],"sub_name":sub["sub_name"],
            "topper":top["full_name"],"sid":top["student_id"],"marks":top["tot"]})
    flash = session.pop("flash", "")
    return render_admin("dashboard", stats=stats, pass_n=pass_n, fail_n=fail_n,
        course_summary=course_summary, toppers=toppers, flash=flash)

# ── Settings ─────────────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/settings", methods=["GET","POST"])
@admin_required
def admin_settings():
    if request.method == "POST":
        action = request.form.get("_action","branding")

        if action == "branding":
            name = request.form.get("college_name","").strip()
            if name: db_mod.set_setting(db(), "college_name", name)
            # Background opacity — slider value 0-100
            opac = request.form.get("bg_opacity","50").strip()
            try:
                opac = str(max(0, min(100, int(opac))))
            except ValueError:
                opac = "50"
            db_mod.set_setting(db(), "bg_opacity", opac)
            # Background size — how the image fits the A4 marksheet page
            bsize = request.form.get("bg_size","cover").strip().lower()
            if bsize not in ("cover","contain"):
                bsize = "cover"
            db_mod.set_setting(db(), "bg_size", bsize)
            for field, kb64, kmime in [("logo","logo_b64","logo_mime"),("bg","bg_b64","bg_mime")]:
                f = request.files.get(field)
                if f and f.filename:
                    if f.mimetype not in ("image/png","image/jpeg","image/gif","image/webp"):
                        session["settings_flash"] = "error||❌ Logo/background must be PNG, JPG, GIF or WEBP."
                        return redirect(url_for("admin_settings"))
                    data = f.read()
                    db_mod.set_setting(db(), kb64,  base64.b64encode(data).decode("ascii"))
                    db_mod.set_setting(db(), kmime, f.mimetype or "image/png")
            session["settings_flash"] = "ok||✅ Branding saved successfully."

        elif action == "ip":
            old = db_mod.get_setting(db(), "admin_allowed_ips") or ""
            db_mod.set_setting(db(), "admin_allowed_ips",
                               request.form.get("admin_allowed_ips","").strip())
            if admin_ip_allowed():
                session["settings_flash"] = "ok||✅ Access rules saved."
            else:
                db_mod.set_setting(db(), "admin_allowed_ips", old)
                session["settings_flash"] = "error||❌ Not saved: that list would lock out your own IP."

        elif action == "password":
            cur_pwd  = request.form.get("current_password","")
            new_pwd  = request.form.get("new_password","")
            conf_pwd = request.form.get("confirm_password","")
            row = db().execute("SELECT * FROM admins WHERE id=?",
                               (session["admin_id"],)).fetchone()
            if not row or not check_password_hash(row["password_hash"], cur_pwd):
                session["settings_flash"] = "error||❌ Current password is incorrect."
            elif len(new_pwd) < 6:
                session["settings_flash"] = "error||❌ New password must be at least 6 characters."
            elif new_pwd != conf_pwd:
                session["settings_flash"] = "error||❌ New password and confirmation do not match."
            else:
                db().execute("UPDATE admins SET password_hash=? WHERE id=?",
                             (generate_password_hash(new_pwd), session["admin_id"]))
                db().commit()
                session["settings_flash"] = "ok||✅ Admin password changed successfully."

        return redirect(url_for("admin_settings"))

    raw = session.pop("settings_flash","")
    ftype, ftext = ("ok","") if not raw else (raw.split("||",1) if "||" in raw else ("ok",raw))
    # Fetch current admin info to display
    admin_row = db().execute("SELECT username FROM admins WHERE id=?",
                             (session.get("admin_id"),)).fetchone()
    admin_username = admin_row["username"] if admin_row else "admin"
    bg_opacity = db_mod.get_setting(db(), "bg_opacity", "50")
    try:
        bg_opacity = str(max(0, min(100, int(bg_opacity))))
    except ValueError:
        bg_opacity = "50"
    bg_size = db_mod.get_setting(db(), "bg_size", "cover") or "cover"
    if bg_size not in ("cover","contain"):
        bg_size = "cover"
    return render_admin("settings", flash_type=ftype, flash_text=ftext,
                        admin_username=admin_username, bg_opacity=bg_opacity,
                        bg_size=bg_size)

# ── Subjects ─────────────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/subjects", methods=["GET","POST"])
@admin_required
def admin_subjects():
    if request.method == "POST":
        try:
            db().execute("INSERT INTO subjects(course,semester,sub_code,sub_name,credits) VALUES(?,?,?,?,?)",
                (request.form.get("course","").strip(), int(request.form.get("semester","1") or 1),
                 request.form.get("sub_code","").strip(), request.form.get("sub_name","").strip(),
                 float(request.form.get("credits","4") or 4)))
            db().commit()
            session["flash_sub"] = "ok||✅ Subject added successfully."
        except sqlite3.IntegrityError:
            session["flash_sub"] = "error||⚠️ Subject code already exists for this course & semester."
        except ValueError:
            session["flash_sub"] = "error||⚠️ Semester and credits must be numbers."
        return redirect(url_for("admin_subjects"))
    rows = db().execute("SELECT * FROM subjects ORDER BY course,semester,sub_code").fetchall()
    recent_subs = db().execute(
        "SELECT * FROM subjects ORDER BY id DESC LIMIT 8").fetchall()
    raw = session.pop("flash_sub","")
    ftype, ftext = ("ok","") if not raw else (raw.split("||",1) if "||" in raw else ("ok",raw))
    return render_admin("subjects", subjects=rows, recent_subs=recent_subs,
                        flash_type=ftype, flash_text=ftext)

@app.route(f"{ADMIN_PREFIX}/subjects/delete/<int:sid>", methods=["POST"])
@admin_required
def admin_subject_delete(sid):
    db().execute("DELETE FROM subjects WHERE id=?", (sid,)); db().commit()
    return redirect(url_for("admin_subjects"))

@app.route(f"{ADMIN_PREFIX}/subjects/bulk-delete", methods=["POST"])
@admin_required
def admin_subjects_bulk_delete():
    """Deletes every selected subject in one go (checkboxes on the Subjects
    page). Marks recorded against those subjects are removed automatically
    via ON DELETE CASCADE - same as the single-subject delete, just batched."""
    ids = [int(x) for x in request.form.getlist("subject_ids") if x.strip().isdigit()]
    if not ids:
        session["flash_sub"] = "error||⚠️ No subjects were selected."
        return redirect(url_for("admin_subjects"))
    ph = ",".join("?" * len(ids))
    n_sub = db().execute(
        f"SELECT COUNT(*) AS c FROM subjects WHERE id IN ({ph})", ids).fetchone()["c"]
    n_marks = db().execute(
        f"SELECT COUNT(*) AS c FROM marks WHERE subject_id IN ({ph})", ids).fetchone()["c"]
    db().execute(f"DELETE FROM subjects WHERE id IN ({ph})", ids)
    db().commit()
    if n_sub:
        extra = f" ({n_marks} related mark record(s) removed too)" if n_marks else ""
        session["flash_sub"] = f"ok||✅ Deleted {n_sub} subject(s){extra}."
    else:
        session["flash_sub"] = "error||⚠️ Selected subject(s) were not found (already deleted?)."
    return redirect(url_for("admin_subjects"))

@app.route(f"{ADMIN_PREFIX}/subjects/sample-csv")
@admin_required
def admin_subjects_sample_csv():
    """Download a blank subjects CSV template."""
    import io as _io, csv as _csv
    buf = _io.StringIO()
    w   = _csv.writer(buf)
    w.writerow(["course","semester","sub_code","sub_name","credits"])
    w.writerow(["B.Sc Computer Science","1","CS101","Programming Fundamentals","4"])
    w.writerow(["B.Sc Computer Science","1","CS102","Mathematics I","4"])
    w.writerow(["B.Com Accounting & Finance","1","BC101","Financial Accounting","4"])
    resp = Response(buf.getvalue(), mimetype="text/csv")
    resp.headers["Content-Disposition"] = 'attachment; filename="subjects_template.csv"'
    return resp

@app.route(f"{ADMIN_PREFIX}/subjects/bulk", methods=["POST"])
@admin_required
def admin_subjects_bulk():
    f = request.files.get("file")
    if not f or not f.filename:
        session["flash_sub"] = "error||⚠️ No file selected."
        return redirect(url_for("admin_subjects"))
    name = secure_filename(f.filename).lower()
    rows = []
    try:
        if name.endswith((".csv",".txt")):
            raw  = f.read().decode("utf-8-sig", errors="ignore")
            text = raw.splitlines()
            if not text:
                session["flash_sub"] = "error||⚠️ File is empty."
                return redirect(url_for("admin_subjects"))
            first = text[0]
            delim = "\t" if ("\t" in first and "," not in first) else                     ";"   if (";"  in first and "," not in first) else ","
            rows = [dict(r) for r in csv.DictReader(text, delimiter=delim)]
        elif name.endswith(".xlsx"):
            if not load_workbook:
                session["flash_sub"] = "error||⚠️ openpyxl not installed."
                return redirect(url_for("admin_subjects"))
            wb = load_workbook(io.BytesIO(f.read()), data_only=True)
            ws = wb.active
            headers = [str(c.value).strip() if c.value else "" for c in ws[1]]
            for r in ws.iter_rows(min_row=2, values_only=True):
                if r and not all(v is None for v in r):
                    rows.append({h: r[i] for i, h in enumerate(headers) if h})
        else:
            session["flash_sub"] = f"error||⚠️ Unsupported file '{name}'."
            return redirect(url_for("admin_subjects"))
    except Exception as e:
        session["flash_sub"] = f"error||⚠️ Could not read file: {e}"
        return redirect(url_for("admin_subjects"))

    if not rows:
        session["flash_sub"] = "error||⚠️ File is empty or has no data rows."
        return redirect(url_for("admin_subjects"))

    def norm(k): return (k or "").strip().lower().replace(" ","_").replace("-","_")
    required = {"course","semester","sub_code","sub_name"}
    missing  = required - {norm(k) for k in rows[0].keys()}
    if missing:
        found = ", ".join(norm(k) for k in rows[0].keys())
        session["flash_sub"] = (
            f"error||⚠️ Wrong column names.\n"
            f"REQUIRED: course, semester, sub_code, sub_name, credits\n"
            f"FOUND: {found}"
        )
        return redirect(url_for("admin_subjects"))

    inserted = skipped_dup = skipped_bad = 0
    for raw_row in rows:
        r = {norm(k): str(v or "").strip() for k,v in raw_row.items()}
        course   = r.get("course","").strip()
        sub_code = r.get("sub_code","").strip()
        sub_name = r.get("sub_name","").strip()
        if not course or not sub_code or not sub_name:
            skipped_bad += 1; continue
        try:
            sem     = int(float(r.get("semester","1") or 1))
            credits = float(r.get("credits","4") or 4)
        except (ValueError,TypeError):
            skipped_bad += 1; continue
        try:
            db().execute(
                "INSERT INTO subjects(course,semester,sub_code,sub_name,credits) VALUES(?,?,?,?,?)",
                (course, sem, sub_code, sub_name, credits))
            inserted += 1
        except sqlite3.IntegrityError:
            skipped_dup += 1
    db().commit()
    parts = [f"✅ Imported {inserted} subject(s)."]
    if skipped_dup: parts.append(f"{skipped_dup} skipped (already exist)")
    if skipped_bad: parts.append(f"{skipped_bad} skipped (bad/empty data)")
    session["flash_sub"] = "ok||" + " ".join(parts)
    return redirect(url_for("admin_subjects"))

# ── Students ─────────────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/students", methods=["GET","POST"])
@admin_required
def admin_students():
    if request.method == "POST":
        sid_val  = request.form.get("student_id","").strip()
        seat_val = request.form.get("seat_no","").strip()
        # Check seat number uniqueness manually (not in schema UNIQUE)
        dup_seat = db().execute("SELECT id FROM students WHERE seat_no=?", (seat_val,)).fetchone()
        dup_sid  = db().execute("SELECT id FROM students WHERE student_id=?", (sid_val,)).fetchone()
        if dup_sid:
            session["flash_stu"] = f"error||⚠️ Student ID '{sid_val}' already exists. Each student must have a unique ID."
        elif dup_seat:
            session["flash_stu"] = f"error||⚠️ Seat Number '{seat_val}' already assigned to another student."
        else:
            try:
                db().execute("""INSERT INTO students
                    (student_id,seat_no,full_name,mother_name,course,semester,email,password_hash)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (sid_val, seat_val,
                     request.form["full_name"].strip(), request.form["mother_name"].strip(),
                     request.form["course"].strip(), _to_int(request.form.get("semester"), 1),
                     request.form.get("email","").strip(),
                     generate_password_hash(request.form.get("password","student123"))))
                db().commit()
                session["flash_stu"] = "ok||✅ Student registered successfully."
            except sqlite3.IntegrityError as e:
                session["flash_stu"] = f"error||⚠️ Database error: {e}"
        return redirect(url_for("admin_students"))
    rows    = db().execute("SELECT * FROM students ORDER BY course,semester,full_name").fetchall()
    courses = [r["course"] for r in db().execute(
        "SELECT DISTINCT course FROM subjects ORDER BY course").fetchall()]
    # Also get courses already used in students table
    stu_courses = [r["course"] for r in db().execute(
        "SELECT DISTINCT course FROM students ORDER BY course").fetchall()]
    all_courses = sorted(set(courses + stu_courses))
    raw = session.pop("flash_stu","")
    ftype, ftext = ("ok","") if not raw else (raw.split("||",1) if "||" in raw else ("ok",raw))
    recent_stus = db().execute(
        "SELECT * FROM students ORDER BY id DESC LIMIT 8").fetchall()
    return render_admin("students", students=rows, all_courses=all_courses,
                        recent_stus=recent_stus, flash_type=ftype, flash_text=ftext)

@app.route(f"{ADMIN_PREFIX}/students/delete/<int:sid>", methods=["POST"])
@admin_required
def admin_student_delete(sid):
    db().execute("DELETE FROM students WHERE id=?", (sid,)); db().commit()
    return redirect(url_for("admin_students"))

@app.route(f"{ADMIN_PREFIX}/students/bulk-delete", methods=["POST"])
@admin_required
def admin_students_bulk_delete():
    """Deletes every selected student in one go (checkboxes on the Students
    page). Their marks are removed automatically via ON DELETE CASCADE —
    same behaviour as the existing single-student delete, just batched."""
    raw_ids = request.form.getlist("student_ids")
    ids = [int(x) for x in raw_ids if x.strip().isdigit()]
    if not ids:
        session["flash_stu"] = "error||⚠️ No students were selected."
        return redirect(url_for("admin_students"))
    placeholders = ",".join("?" * len(ids))
    n = db().execute(
        f"SELECT COUNT(*) AS c FROM students WHERE id IN ({placeholders})", ids
    ).fetchone()["c"]
    db().execute(f"DELETE FROM students WHERE id IN ({placeholders})", ids)
    db().commit()
    session["flash_stu"] = (
        f"ok||✅ Deleted {n} student(s)." if n
        else "error||⚠️ Selected student(s) were not found (already deleted?)."
    )
    return redirect(url_for("admin_students"))

@app.route(f"{ADMIN_PREFIX}/students/reset-password", methods=["POST"])
@admin_required
def admin_student_reset_password():
    """Admin resets a specific student's password, from the Security page.

    The target student's id is read from POST body (the selected option's
    value), not from the URL — this removes the earlier dependency on
    JavaScript rewriting the form's action attribute before submit, which
    was fragile and, on failure, silently sent the reset to a non-existent
    student id.
    """
    raw_sid = request.form.get("student_id","").strip()
    new_pwd = request.form.get("new_password","").strip()

    if not raw_sid:
        session["sec_flash"] = "error||⚠️ Please select a student first."
        return redirect(url_for("admin_security"))
    try:
        sid = int(raw_sid)
    except ValueError:
        session["sec_flash"] = "error||⚠️ Invalid student selected."
        return redirect(url_for("admin_security"))
    if len(new_pwd) < 6:
        session["sec_flash"] = "error||⚠️ Password must be at least 6 characters."
        return redirect(url_for("admin_security"))

    row = db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    if not row:
        session["sec_flash"] = "error||⚠️ Student not found."
        return redirect(url_for("admin_security"))

    db().execute("UPDATE students SET password_hash=? WHERE id=?",
                 (generate_password_hash(new_pwd), sid))
    db().execute(
        "INSERT INTO password_changes(student_pk,student_id,full_name,ip_address) VALUES(?,?,?,?)",
        (row["id"], row["student_id"], row["full_name"],
         f"admin:{session.get('admin_user','?')} via {_client_ip()}"))
    db().commit()
    session["sec_flash"] = f"ok||✅ Password reset for {row['full_name']} ({row['student_id']}). Share the new password with them directly."
    return redirect(url_for("admin_security"))

@app.route(f"{ADMIN_PREFIX}/students/sample-csv")
@admin_required
def admin_students_sample_csv():
    """Download a blank students CSV template."""
    import io as _io, csv as _csv
    buf = _io.StringIO()
    w   = _csv.writer(buf)
    w.writerow(["student_id","seat_no","full_name","mother_name","course","semester","email","password"])
    w.writerow(["CS1001","SC101","Rahul Sharma","Sunita Sharma","B.Sc Computer Science","1","rahul@student.edu","student123"])
    w.writerow(["BC1001","SB101","Priya Patel","Anita Patel","B.Com Accounting & Finance","1","priya@student.edu","student123"])
    resp = Response(buf.getvalue(), mimetype="text/csv")
    resp.headers["Content-Disposition"] = 'attachment; filename="students_template.csv"'
    return resp

@app.route(f"{ADMIN_PREFIX}/students/bulk", methods=["POST"])
@admin_required
def admin_students_bulk():
    f = request.files.get("file")
    if not f or not f.filename:
        session["flash_stu"] = "error||⚠️ No file selected."
        return redirect(url_for("admin_students"))
    name = secure_filename(f.filename).lower()
    rows = []
    try:
        if name.endswith((".csv",".txt")):
            raw  = f.read().decode("utf-8-sig", errors="ignore")
            text = raw.splitlines()
            if not text:
                session["flash_stu"] = "error||⚠️ File is empty."
                return redirect(url_for("admin_students"))
            first = text[0]
            delim = "\t" if ("\t" in first and "," not in first) else                     ";"   if (";"  in first and "," not in first) else ","
            rows = [dict(r) for r in csv.DictReader(text, delimiter=delim)]
        elif name.endswith(".xlsx"):
            if not load_workbook:
                session["flash_stu"] = "error||⚠️ openpyxl not installed."
                return redirect(url_for("admin_students"))
            wb = load_workbook(io.BytesIO(f.read()), data_only=True)
            ws = wb.active
            headers = [str(c.value).strip() if c.value else "" for c in ws[1]]
            for r in ws.iter_rows(min_row=2, values_only=True):
                if r and not all(v is None for v in r):
                    rows.append({h: r[i] for i, h in enumerate(headers) if h})
        else:
            session["flash_stu"] = f"error||⚠️ Unsupported file '{name}'."
            return redirect(url_for("admin_students"))
    except Exception as e:
        session["flash_stu"] = f"error||⚠️ Could not read file: {e}"
        return redirect(url_for("admin_students"))

    if not rows:
        session["flash_stu"] = "error||⚠️ File is empty or has no data rows."
        return redirect(url_for("admin_students"))

    def norm(k): return (k or "").strip().lower().replace(" ","_").replace("-","_")
    required = {"student_id","seat_no","full_name","mother_name","course","semester"}
    missing  = required - {norm(k) for k in rows[0].keys()}
    if missing:
        found = ", ".join(norm(k) for k in rows[0].keys())
        session["flash_stu"] = (
            f"error||⚠️ Wrong column names.\n"
            f"REQUIRED: student_id, seat_no, full_name, mother_name, course, semester\n"
            f"OPTIONAL: email, password\n"
            f"FOUND: {found}"
        )
        return redirect(url_for("admin_students"))

    inserted = skipped_dup = skipped_bad = 0
    dup_ids  = []
    for raw_row in rows:
        r = {norm(k): str(v or "").strip() for k,v in raw_row.items()}
        sid        = r.get("student_id","").strip()
        seat       = r.get("seat_no","").strip()
        full_name  = r.get("full_name","").strip()
        mother     = r.get("mother_name","").strip()
        course     = r.get("course","").strip()
        email      = r.get("email","").strip()
        password   = r.get("password","student123").strip() or "student123"
        if not sid or not seat or not full_name or not mother or not course:
            skipped_bad += 1; continue
        try:
            sem = int(float(r.get("semester","1") or 1))
        except (ValueError,TypeError):
            skipped_bad += 1; continue
        if db().execute("SELECT 1 FROM students WHERE seat_no=? AND student_id<>?",
                        (seat, sid)).fetchone():
            skipped_bad += 1; continue
        try:
            db().execute(
                """INSERT INTO students
                   (student_id,seat_no,full_name,mother_name,course,semester,email,password_hash)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (sid, seat, full_name, mother, course, sem, email,
                 generate_password_hash(password)))
            inserted += 1
        except sqlite3.IntegrityError:
            skipped_dup += 1
            dup_ids.append(sid)
    db().commit()
    parts = [f"✅ Imported {inserted} student(s)."]
    if skipped_dup:
        parts.append(f"{skipped_dup} skipped (duplicate student_id: {', '.join(dup_ids[:5])}{'...' if len(dup_ids)>5 else ''})")
    if skipped_bad:
        parts.append(f"{skipped_bad} skipped (missing/invalid fields or duplicate seat number)")
    session["flash_stu"] = "ok||" + " ".join(parts)
    return redirect(url_for("admin_students"))

# ── Marks ─────────────────────────────────────────────────────────────────────
def _marks_error(intm, uexm):
    """Server-side guard (the HTML inputs have min/max, but a crafted request
    or a CSV upload bypasses them): internal 0-40, university 0-60."""
    import math
    if not (math.isfinite(intm) and math.isfinite(uexm)):
        return "Marks must be valid numbers."
    if not 0 <= intm <= 40:
        return "Internal marks must be between 0 and 40."
    if not 0 <= uexm <= 60:
        return "University marks must be between 0 and 60."
    return None

@app.route(f"{ADMIN_PREFIX}/marks", methods=["GET","POST"])
@admin_required
def admin_marks():
    msg = ""
    if request.method == "POST":
        student_pk = request.form.get("student_pk","").strip()
        subject_id = request.form.get("subject_id","").strip()
        if not student_pk or not subject_id:
            msg = "error||⚠️ Please select both a Subject and a Student before saving."
        else:
            try:
                intm = float(request.form.get("internal_marks","0") or 0)
                uexm = float(request.form.get("university_marks","0") or 0)
                err = _marks_error(intm, uexm)
                if err:
                    raise ValueError(err)
                if not db().execute("""SELECT 1 FROM students st JOIN subjects s ON s.course=st.course
                                       WHERE st.id=? AND s.id=?""", (student_pk, subject_id)).fetchone():
                    raise ValueError("This student is not enrolled in that subject's course.")
                db().execute("""INSERT INTO marks(student_id,subject_id,internal_marks,university_marks)
                    VALUES(?,?,?,?) ON CONFLICT(student_id,subject_id) DO UPDATE SET
                    internal_marks=excluded.internal_marks,university_marks=excluded.university_marks""",
                    (student_pk, subject_id, intm, uexm))
                db().commit()
                msg = "ok||✅ Marks saved successfully."
            except ValueError as e:
                if "could not convert" in str(e):
                    e = "Marks must be numbers."
                msg = f"error||⚠️ Could not save marks: {e}"
            except Exception as e:
                msg = f"error||⚠️ Could not save marks: {e}"
    students = db().execute("SELECT * FROM students ORDER BY full_name").fetchall()
    subjects = db().execute("SELECT * FROM subjects ORDER BY course,semester,sub_code").fetchall()
    recent   = db().execute("""SELECT m.*,st.full_name,st.student_id,s.sub_code,s.sub_name,
                                      st.course, st.semester as st_sem
        FROM marks m JOIN students st ON st.id=m.student_id
        JOIN subjects s ON s.id=m.subject_id ORDER BY m.id DESC LIMIT 25""").fetchall()
    # Pop all possible flash keys the marks page may use
    raw_flash = session.pop("flash", "") or session.pop("flash_marks", "")
    flash_type = "ok"; flash_text = ""
    if raw_flash:
        if "||" in raw_flash:
            flash_type, flash_text = raw_flash.split("||", 1)
        else:
            flash_text = raw_flash
    # msg from POST also uses type||text format
    msg_type = "ok"; msg_text = ""
    if msg:
        if "||" in msg:
            msg_type, msg_text = msg.split("||", 1)
        else:
            msg_text = msg
    # JSON for JS: subject→students mapping
    subjects_json = _script_json([
        {"id": s["id"], "sub_code": s["sub_code"], "sub_name": s["sub_name"],
         "course": s["course"], "semester": s["semester"]}
        for s in subjects
    ])
    students_json = _script_json([
        {"id": s["id"], "student_id": s["student_id"], "full_name": s["full_name"],
         "course": s["course"], "semester": s["semester"]}
        for s in students
    ])
    recent_stus = db().execute("SELECT * FROM students ORDER BY id DESC LIMIT 5").fetchall()
    recent_subs = db().execute("SELECT * FROM subjects ORDER BY id DESC LIMIT 5").fetchall()
    return render_admin("marks", students=students, subjects=subjects,
                        recent_stus=recent_stus, recent_subs=recent_subs,
                        recent=recent, message=msg_text, message_type=msg_type,
                        flash_text=flash_text, flash_type=flash_type,
                        subjects_json=subjects_json, students_json=students_json)

@app.route(f"{ADMIN_PREFIX}/marks/sample-csv")
@admin_required
def admin_marks_sample_csv():
    """Download a ready-to-fill CSV pre-populated with all registered
    student IDs and subject codes so the user never has a mismatch."""
    students = db().execute(
        "SELECT student_id, full_name, course, semester FROM students ORDER BY course, semester, full_name"
    ).fetchall()
    subjects = db().execute(
        "SELECT sub_code, sub_name, course, semester FROM subjects ORDER BY course, semester, sub_code"
    ).fetchall()

    buf = io.StringIO()
    w   = csv.writer(buf)
    w.writerow(["student_id", "sub_code", "internal_marks", "university_marks"])

    if students and subjects:
        # Pre-fill one row per student × subject combination (same course+semester)
        for st in students:
            subs_for_student = [s for s in subjects
                                if s["course"] == st["course"] and s["semester"] == st["semester"]]
            for sub in subs_for_student:
                w.writerow([_csv_safe(st["student_id"]), _csv_safe(sub["sub_code"]), "", ""])
    else:
        # No data yet — write example rows
        w.writerow(["STU001", "CS101", "35", "58"])
        w.writerow(["STU001", "CS102", "30", "52"])
        w.writerow(["STU002", "CS101", "38", "60"])

    resp = Response(buf.getvalue(), mimetype="text/csv")
    resp.headers["Content-Disposition"] = 'attachment; filename="marks_template.csv"'
    return resp


@app.route(f"{ADMIN_PREFIX}/marks/bulk", methods=["POST"])
@admin_required
def admin_marks_bulk():
    f = request.files.get("file")
    if not f or not f.filename:
        session["flash"] = "error||⚠️ No file selected."
        return redirect(url_for("admin_marks"))

    name = secure_filename(f.filename).lower()
    rows = []
    try:
        if name.endswith((".csv", ".txt")):
            raw  = f.read().decode("utf-8-sig", errors="ignore")
            text = raw.splitlines()
            if not text:
                session["flash"] = "error||⚠️ File is empty."
                return redirect(url_for("admin_marks"))
            first = text[0]
            delim = "\t" if ("\t" in first and "," not in first) else \
                    ";"  if (";" in first  and "," not in first) else ","
            rows = [dict(r) for r in csv.DictReader(text, delimiter=delim)]

        elif name.endswith(".xlsx"):
            if not load_workbook:
                session["flash"] = "error||⚠️ openpyxl not installed. Run: pip install openpyxl"
                return redirect(url_for("admin_marks"))
            wb = load_workbook(io.BytesIO(f.read()), data_only=True)
            ws = wb.active
            headers = [str(c.value).strip() if c.value else "" for c in ws[1]]
            for r in ws.iter_rows(min_row=2, values_only=True):
                if r and not all(v is None for v in r):
                    rows.append({h: r[i] for i, h in enumerate(headers) if h})
        else:
            session["flash"] = f"error||⚠️ Unsupported file type '{name}'. Use .csv, .txt or .xlsx"
            return redirect(url_for("admin_marks"))

    except Exception as e:
        session["flash"] = f"error||⚠️ Could not read file: {e}"
        return redirect(url_for("admin_marks"))

    if not rows:
        session["flash"] = "error||⚠️ File is empty or has no data rows."
        return redirect(url_for("admin_marks"))

    # ── Normalise column names (case-insensitive, spaces→underscores) ─────────
    def norm(k): return (k or "").strip().lower().replace(" ", "_").replace("-", "_")
    first_keys = {norm(k) for k in rows[0].keys()}
    required   = {"student_id", "sub_code", "internal_marks", "university_marks"}
    missing    = required - first_keys

    if missing:
        # Build a helpful message showing what we found vs what we need
        found_cols = ", ".join(sorted(first_keys)) or "(none)"
        session["flash"] = (
            f"error||⚠️ Wrong column names in your file.\n"
            f"REQUIRED: student_id, sub_code, internal_marks, university_marks\n"
            f"FOUND IN FILE: {found_cols}\n"
            f"TIP: Download the sample CSV — it already has the correct column names."
        )
        return redirect(url_for("admin_marks"))

    # ── Fetch all valid IDs from DB for fast lookup + diagnosis ───────────────
    all_student_ids = {
        r["student_id"] for r in
        db().execute("SELECT student_id FROM students").fetchall()
    }
    all_sub_codes = {
        r["sub_code"] for r in
        db().execute("SELECT sub_code FROM subjects").fetchall()
    }

    inserted      = 0
    blank_rows    = 0
    bad_rows      = []   # (row_num, reason, values)
    unknown_sids  = set()
    unknown_codes = set()

    for row_num, raw_row in enumerate(rows, start=2):   # row 1 = header
        r       = {norm(k): v for k, v in raw_row.items()}
        sid_txt = str(r.get("student_id", "") or "").strip()
        code    = str(r.get("sub_code", "")   or "").strip()

        # Empty student_id or sub_code
        if not sid_txt or not code:
            bad_rows.append((row_num, "empty student_id or sub_code",
                             f"student_id='{sid_txt}' sub_code='{code}'"))
            continue

        # Untouched rows of the pre-filled template are not zeros
        raw_int, raw_uex = (("" if r.get(k) is None else str(r.get(k)).strip())
                            for k in ("internal_marks", "university_marks"))
        if not raw_int and not raw_uex:
            blank_rows += 1
            continue
        if not raw_int or not raw_uex:
            bad_rows.append((row_num, "one of the two marks is blank",
                             f"int='{raw_int}' uex='{raw_uex}'"))
            continue

        # Parse marks
        try:
            intm = float(raw_int)
            uexm = float(raw_uex)
        except (ValueError, TypeError):
            bad_rows.append((row_num, "internal_marks or university_marks is not a number",
                             f"int='{r.get('internal_marks')}' uex='{r.get('university_marks')}'"))
            continue

        # Marks out of range (internal 0-40, university 0-60)
        _err = _marks_error(intm, uexm)
        if _err:
            bad_rows.append((row_num, _err, f"int='{intm}' uex='{uexm}'"))
            continue

        # student_id not in DB
        if sid_txt not in all_student_ids:
            unknown_sids.add(sid_txt)
            continue

        # sub_code not in DB
        if code not in all_sub_codes:
            unknown_codes.add(code)
            continue

        # All good — upsert
        st = db().execute("SELECT id FROM students WHERE student_id=?", (sid_txt,)).fetchone()
        # The same code can exist in several courses: match the student's own
        # course, preferring the student's current semester.
        sb = db().execute("""SELECT s.id FROM subjects s JOIN students x ON x.course=s.course
                             WHERE x.id=? AND s.sub_code=?
                             ORDER BY (s.semester=x.semester) DESC, s.semester DESC LIMIT 1""",
                          (st["id"], code)).fetchone()
        if not sb:
            bad_rows.append((row_num, "subject is not part of this student's course",
                             f"student_id={sid_txt} sub_code={code}"))
            continue

        db().execute("""
            INSERT INTO marks(student_id,subject_id,internal_marks,university_marks)
            VALUES(?,?,?,?)
            ON CONFLICT(student_id,subject_id) DO UPDATE SET
              internal_marks=excluded.internal_marks,
              university_marks=excluded.university_marks
        """, (st["id"], sb["id"], intm, uexm))
        inserted += 1

    db().commit()

    # ── Build a detailed diagnostic flash message ──────────────────────────────
    if inserted > 0 and not blank_rows and not unknown_sids and not unknown_codes and not bad_rows:
        session["flash"] = f"ok||✅ Successfully imported {inserted} mark record(s)."
        return redirect(url_for("admin_marks"))

    lines = []
    if inserted:
        lines.append(f"✅ Imported {inserted} record(s).")
    else:
        lines.append("❌ 0 records imported — see the diagnosis below.")

    if blank_rows:
        lines.append(f"{blank_rows} row(s) with no marks were left untouched.")

    if unknown_sids:
        db_ids = sorted(all_student_ids)
        lines.append(
            f"\n🔴 {len(unknown_sids)} unknown Student ID(s) in your file:\n"
            + "   " + ", ".join(sorted(unknown_sids)[:10])
        )
        lines.append(
            "   Registered IDs in the database:\n"
            + "   " + (", ".join(db_ids[:10]) if db_ids else "(none registered yet)")
        )
        lines.append("   ➜ Check spelling, leading zeros, or spaces in the Student ID column.")

    if unknown_codes:
        db_codes = sorted(all_sub_codes)
        lines.append(
            f"\n🔴 {len(unknown_codes)} unknown Subject Code(s) in your file:\n"
            + "   " + ", ".join(sorted(unknown_codes)[:10])
        )
        lines.append(
            "   Registered codes in the database:\n"
            + "   " + (", ".join(db_codes[:10]) if db_codes else "(no subjects added yet)")
        )
        lines.append("   ➜ Add the missing subjects first (Subjects page), then re-upload.")

    if bad_rows:
        lines.append(f"\n🟡 {len(bad_rows)} row(s) skipped due to bad data:")
        for row_num, reason, vals in bad_rows[:5]:   # show max 5
            lines.append(f"   Row {row_num}: {reason} — {vals}")
        if len(bad_rows) > 5:
            lines.append(f"   ... and {len(bad_rows)-5} more.")

    lines.append("\n💡 TIP: Click 'Download Sample CSV' to get a pre-filled template with your exact student IDs and subject codes.")

    session["flash"] = "diag||" + "\n".join(lines)
    return redirect(url_for("admin_marks"))

# ── Subject update ──────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/subjects/update/<int:sid>", methods=["POST"])
@admin_required
def admin_subject_update(sid):
    try:
        db().execute("""UPDATE subjects SET course=?,semester=?,sub_code=?,sub_name=?,credits=?
                        WHERE id=?""",
            (request.form.get("course","").strip(),
             int(request.form.get("semester","1") or 1),
             request.form.get("sub_code","").strip(),
             request.form.get("sub_name","").strip(),
             float(request.form.get("credits","4") or 4),
             sid))
        db().commit()
        session["flash_sub"] = "ok||✅ Subject updated successfully."
    except sqlite3.IntegrityError:
        session["flash_sub"] = "error||⚠️ Subject code already exists for that course & semester."
    except ValueError:
        session["flash_sub"] = "error||⚠️ Semester and credits must be numbers."
    return redirect(url_for("admin_subjects"))

# ── Student update ──────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/students/update/<int:sid>", methods=["POST"])
@admin_required
def admin_student_update(sid):
    form = {k: request.form.get(k, "").strip() for k in
            ("student_id","seat_no","full_name","mother_name","course","email","password")}
    new_pwd = form.pop("password")
    error = None
    if not all(form[k] for k in ("student_id","seat_no","full_name","mother_name","course")):
        error = "All fields except email are required."
    elif db().execute("SELECT 1 FROM students WHERE student_id=? AND id<>?",
                      (form["student_id"], sid)).fetchone():
        error = f"Student ID '{form['student_id']}' already exists."
    elif db().execute("SELECT 1 FROM students WHERE seat_no=? AND id<>?",
                      (form["seat_no"], sid)).fetchone():
        error = f"Seat Number '{form['seat_no']}' is already assigned."
    elif new_pwd and len(new_pwd) < 6:
        error = "New password must be at least 6 characters."
    if error:
        session["flash_stu"] = f"error||⚠️ {error}"
        return redirect(url_for("admin_students"))
    db().execute("""UPDATE students SET student_id=?,seat_no=?,full_name=?,mother_name=?,
                    course=?,semester=?,email=? WHERE id=?""",
        (form["student_id"], form["seat_no"], form["full_name"], form["mother_name"],
         form["course"], _to_int(request.form.get("semester"), 1), form["email"], sid))
    if new_pwd:
        db().execute("UPDATE students SET password_hash=? WHERE id=?",
                     (generate_password_hash(new_pwd), sid))
    db().commit()
    session["flash_stu"] = "ok||✅ Student record updated."
    return redirect(url_for("admin_students"))

# ── Marks update (same upsert, already works) ───────────────────────────────
@app.route(f"{ADMIN_PREFIX}/marks/update/<int:mid>", methods=["POST"])
@admin_required
def admin_mark_update(mid):
    try:
        intm = float(request.form.get("internal_marks","0") or 0)
        uexm = float(request.form.get("university_marks","0") or 0)
    except ValueError:
        session["flash"] = "error||⚠️ Marks must be numbers."
        return redirect(url_for("admin_marks"))
    err = _marks_error(intm, uexm)
    if err:
        session["flash"] = f"error||⚠️ {err}"
        return redirect(url_for("admin_marks"))
    db().execute("UPDATE marks SET internal_marks=?,university_marks=? WHERE id=?",
                 (intm, uexm, mid))
    db().commit()
    session["flash"] = "ok||✅ Marks updated."
    return redirect(url_for("admin_marks"))

@app.route(f"{ADMIN_PREFIX}/marks/delete/<int:mid>", methods=["POST"])
@admin_required
def admin_mark_delete(mid):
    db().execute("DELETE FROM marks WHERE id=?", (mid,))
    db().commit()
    session["flash"] = "ok||✅ Mark record deleted."
    return redirect(url_for("admin_marks"))

@app.route(f"{ADMIN_PREFIX}/marks/bulk-delete", methods=["POST"])
@admin_required
def admin_marks_bulk_delete():
    """Bulk-deletes mark records, in one of two ways:
      1. mark_ids          - the rows ticked in the 'Recent Mark Entries' table
      2. filter_subject_id / filter_student_id - EVERY mark for that subject
         and/or student (not limited to the rows shown on screen)."""
    ids = [int(x) for x in request.form.getlist("mark_ids") if x.strip().isdigit()]
    if ids:
        ph = ",".join("?" * len(ids))
        cur = db().execute(f"DELETE FROM marks WHERE id IN ({ph})", ids)
    else:
        sub = request.form.get("filter_subject_id", "").strip()
        stu = request.form.get("filter_student_id", "").strip()
        where, args = [], []
        if sub.isdigit(): where.append("subject_id=?"); args.append(int(sub))
        if stu.isdigit(): where.append("student_id=?"); args.append(int(stu))
        if not where:
            session["flash"] = "error||⚠️ Nothing selected - tick some rows, or choose a subject and/or student."
            return redirect(url_for("admin_marks"))
        cur = db().execute("DELETE FROM marks WHERE " + " AND ".join(where), args)
    n = cur.rowcount
    db().commit()
    session["flash"] = (f"ok||✅ Deleted {n} mark record(s)." if n
                        else "error||⚠️ No matching mark records were found.")
    return redirect(url_for("admin_marks"))


# ── Analyzer ─────────────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/analyzer")
@admin_required
def admin_analyzer():
    f_course = (request.args.get("course") or "").strip()
    f_sem    = (request.args.get("semester") or "").strip()
    q = "SELECT * FROM students"; where=[]; params=[]
    if f_course: where.append("course=?"); params.append(f_course)
    if f_sem:    where.append("semester=?"); params.append(_to_int(f_sem, -1))
    if where:    q += " WHERE " + " AND ".join(where)
    students = db().execute(q, params).fetchall()

    grade_dist = {g:0 for g in ["O","A+","A","B+","B","C","F"]}
    perf=[]; sub_marks={}; pass_n=fail_n=perc_sum=perc_n=0
    for st in students:
        sh = db_mod.compute_marksheet(db(), st["id"])
        if not sh["subjects"]: continue
        if sh["result"]=="PASS": pass_n+=1
        else: fail_n+=1
        perc_sum+=sh["percentage"]; perc_n+=1
        perf.append({"student_id":st["student_id"],"name":st["full_name"],
            "course":st["course"],"sem":st["semester"],
            "percentage":sh["percentage"],"sgpa":sh["sgpa"],"cgpa":sh["cgpa"],"result":sh["result"]})
        for s in sh["subjects"]:
            grade_dist[s["grade"]] = grade_dist.get(s["grade"],0)+1
            sub_marks.setdefault((s["sub_code"],s["sub_name"]),[]).append(s["tot"])

    top    = sorted(perf, key=lambda r:r["percentage"], reverse=True)[:10]
    bottom = sorted(perf, key=lambda r:r["percentage"])[:10]
    subject_stats = [{"code":c,"name":n,"n":len(a),
        "avg":round(sum(a)/len(a),2) if a else 0,
        "fails":sum(1 for x in a if x<40),
        "fail_pct":round(sum(1 for x in a if x<40)*100/len(a),1) if a else 0}
        for (c,n),a in sub_marks.items()]
    weakest   = sorted(subject_stats, key=lambda r:r["avg"])[:8]
    strongest = sorted(subject_stats, key=lambda r:r["avg"], reverse=True)[:8]
    overall   = round(perc_sum/perc_n,2) if perc_n else 0

    all_courses=[r["course"]   for r in db().execute("SELECT DISTINCT course FROM students ORDER BY course").fetchall()]
    all_sems   =[r["semester"] for r in db().execute("SELECT DISTINCT semester FROM students ORDER BY semester").fetchall()]

    if request.args.get("export")=="csv":
        buf=io.StringIO(); w=csv.writer(buf)
        w.writerow(["Student ID","Name","Course","Semester","Percentage","SGPA","CGPA","Result"])
        for r in perf: w.writerow([_csv_safe(r["student_id"]),_csv_safe(r["name"]),_csv_safe(r["course"]),r["sem"],r["percentage"],r["sgpa"],r["cgpa"],r["result"]])
        resp=Response(buf.getvalue(),mimetype="text/csv")
        resp.headers["Content-Disposition"]='attachment; filename="analyzer_export.csv"'
        return resp

    return render_admin("analyzer", grade_dist=grade_dist, top=top, bottom=bottom,
        weakest=weakest, strongest=strongest, overall=overall,
        pass_n=pass_n, fail_n=fail_n, total=len(perf),
        f_course=f_course, f_sem=f_sem, all_courses=all_courses, all_sems=all_sems)

# ── Security ──────────────────────────────────────────────────────────────────
@app.route(f"{ADMIN_PREFIX}/check-dup")
@admin_required
def admin_check_dup():
    """AJAX endpoint: check if student_id or seat_no already exists."""
    field = request.args.get("field","")
    value = request.args.get("value","").strip()
    if not field or not value:
        return jsonify({"exists": False})
    if field == "student_id":
        row = db().execute("SELECT id FROM students WHERE student_id=?", (value,)).fetchone()
    elif field == "seat_no":
        row = db().execute("SELECT id FROM students WHERE seat_no=?", (value,)).fetchone()
    else:
        return jsonify({"exists": False})
    return jsonify({"exists": row is not None})

@app.route(f"{ADMIN_PREFIX}/security")
@admin_required
def admin_security():
    logs      = db().execute("SELECT * FROM password_changes ORDER BY changed_at DESC").fetchall()
    students  = db().execute("SELECT id,student_id,full_name,course,semester FROM students ORDER BY course,full_name").fetchall()
    courses   = db().execute("SELECT DISTINCT course FROM students ORDER BY course").fetchall()
    sec_flash = session.pop("sec_flash","")
    ftype, ftext = ("ok","") if not sec_flash else (sec_flash.split("||",1) if "||" in sec_flash else ("ok",sec_flash))
    return render_admin("security", logs=logs, students=students,
                        courses=courses, flash_type=ftype, flash_text=ftext)


# ══════════════════════════════════════════════════════════════════════════════
#  ADMIN HTML / CSS
# ══════════════════════════════════════════════════════════════════════════════
ADMIN_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');

/* ── Classic Institutional theme: Navy + Gold on clean light surfaces ──
   Shared palette with the Student Portal so both apps look like one product. */
:root{
  --navy-900:#0f2340; --navy-800:#15305a; --navy-700:#1b3a66; --navy-600:#244a82;
  --bg:#f3f5f9;
  --surface:#ffffff;
  --card:#ffffff;
  --card-2:#f8fafc;
  --border:#dfe5ee;
  --border-2:#c9d3e1;
  --text:#1a2233;
  --muted:#5b6778;
  --dim:#8a94a6;

  /* Primary — classic navy */
  --primary:#1b3a66;
  --primary-2:#244a82;
  --primary-50:rgba(27,58,102,.08);
  --primary-glow:rgba(27,58,102,.22);

  /* Accent — antique gold */
  --accent:#b8912f;
  --accent-2:#d4b04a;
  --accent-50:rgba(184,145,47,.14);
  --gold:#b8912f;
  --cyan-2:#244a82;   /* legacy name still used by a few headings */
  --indigo:#1b3a66;   /* legacy name */

  /* Semantic */
  --good:#1f7a4d;--good-bg:rgba(31,122,77,.10);
  --bad:#b3261e; --bad-bg:rgba(179,38,30,.09);
  --warn:#a16207;--warn-bg:rgba(184,145,47,.14);
  --info:#2f5597;--info-bg:rgba(47,85,151,.10);

  --grad:linear-gradient(135deg,#15305a 0%,#2b5290 100%);
  --grad-gold:linear-gradient(135deg,#b8912f 0%,#d4b04a 100%);
  --grad-warm:linear-gradient(135deg,#b8912f 0%,#d4b04a 100%);
  --glow:rgba(27,58,102,.20);
  --radius:12px;
}

*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{
  font-family:'Inter',system-ui,sans-serif;
  background:var(--bg);color:var(--text);
  min-height:100vh;letter-spacing:.005em;
}
a{color:var(--primary-2);text-decoration:none}
a:hover{color:var(--accent);text-decoration:none}

/* ── Layout ── */
.layout{display:flex;min-height:100vh}
.sidebar{
  width:244px;
  background:linear-gradient(180deg,var(--navy-900) 0%,#0b1b33 100%);
  border-right:3px solid var(--accent);
  padding:20px 12px;
  position:sticky;top:0;height:100vh;
  display:flex;flex-direction:column;flex-shrink:0;
}
.logo-area{
  display:flex;align-items:center;gap:10px;
  margin-bottom:24px;padding:8px 8px 16px;
  border-bottom:1px solid rgba(255,255,255,.14);
}
.logo-area span{font-size:15px;font-weight:800;letter-spacing:-.01em;color:#fff}
.logo-area img{height:30px;border-radius:8px;background:#fff;padding:2px}
.sidebar nav{flex:1;display:flex;flex-direction:column;gap:2px;padding-top:4px;overflow-y:auto}
.sidebar nav a{
  display:flex;align-items:center;gap:10px;
  padding:10px 12px;border-radius:8px;
  color:rgba(255,255,255,.74);font-size:13.5px;font-weight:500;
  transition:all .15s ease;text-decoration:none;
  border-left:3px solid transparent;
}
.sidebar nav a:hover{background:rgba(255,255,255,.08);color:#fff}
.sidebar nav a.active{
  background:rgba(255,255,255,.12);color:#fff;font-weight:700;
  border-left-color:var(--accent-2);
}
.sidebar nav a.active:hover{color:#fff}
.logout-link{
  display:flex;align-items:center;gap:8px;
  padding:10px 12px;color:rgba(255,255,255,.6);font-size:13px;
  border-top:1px solid rgba(255,255,255,.14);margin-top:10px;padding-top:14px;
  transition:color .15s;
}
.logout-link:hover{color:var(--accent-2)}
.main{flex:1;padding:28px 32px;min-width:0;max-width:100%}

/* ── Top bar ── */
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px;
  padding-bottom:14px;border-bottom:2px solid var(--accent-50)}
.topbar h2{font-size:22px;font-weight:800;color:var(--navy-800)}
.topbar h2 span{color:var(--accent)}

/* ── Buttons ── */
.btn{
  display:inline-flex;align-items:center;gap:6px;
  background:var(--grad);color:#fff;
  padding:10px 18px;border-radius:8px;border:0;
  cursor:pointer;font-weight:600;font-size:13.5px;
  box-shadow:0 2px 8px var(--primary-glow);
  transition:transform .12s ease,box-shadow .12s ease;
  font-family:inherit;white-space:nowrap;
}
.btn:hover{transform:translateY(-1px);box-shadow:0 5px 16px var(--primary-glow);
  text-decoration:none;color:#fff}
.btn.ghost{
  background:transparent;border:1.5px solid var(--primary);
  color:var(--primary);box-shadow:none;
}
.btn.ghost:hover{background:var(--primary-50);color:var(--primary)}
.btn.danger{
  background:linear-gradient(135deg,#8e1b15,#b3261e);
  box-shadow:0 2px 8px rgba(179,38,30,.28);
}
.btn.danger:hover{box-shadow:0 5px 16px rgba(179,38,30,.35)}
.btn.amber{
  background:var(--grad-gold);color:#241a02;
  box-shadow:0 2px 8px rgba(184,145,47,.3);
}
.btn.amber:hover{color:#241a02}
.btn.sm{padding:6px 12px;font-size:12.5px;border-radius:7px}

/* ── Cards ── */
.card{
  background:var(--card);
  border:1px solid var(--border);
  border-radius:var(--radius);
  padding:22px;margin-bottom:20px;
  box-shadow:0 2px 12px rgba(15,35,64,.06);
  position:relative;overflow:hidden;
}
.card::before{
  content:'';position:absolute;top:0;left:0;right:0;height:3px;
  background:var(--grad-gold);
}
.card h3{
  font-size:15px;font-weight:700;
  color:var(--navy-800);margin-bottom:16px;
}

/* ── Stat grid ── */
.stat-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px}
.stat{
  background:var(--card);border:1px solid var(--border);
  border-radius:var(--radius);padding:20px;
  position:relative;overflow:hidden;
  box-shadow:0 2px 10px rgba(15,35,64,.05);
  transition:border-color .2s,transform .2s;
}
.stat:hover{border-color:var(--accent);transform:translateY(-2px)}
.stat::after{
  content:'';position:absolute;bottom:0;left:0;right:0;height:3px;
  background:var(--grad);
}
.stat .k{font-size:11px;color:var(--muted);text-transform:uppercase;
  letter-spacing:.09em;font-weight:600}
.stat .v{font-size:30px;font-weight:800;margin-top:8px;color:var(--navy-700)}

/* ── Forms ── */
.field{display:flex;flex-direction:column;gap:5px;margin-bottom:14px}
.field label{
  font-size:11.5px;color:var(--muted);
  font-weight:600;text-transform:uppercase;letter-spacing:.07em;
}
.field input,.field select,.field textarea{
  background:var(--surface);color:var(--text);
  border:1.5px solid var(--border-2);
  padding:10px 13px;border-radius:8px;
  font-size:13.5px;outline:none;font-family:inherit;
  transition:border-color .15s,box-shadow .15s;
}
.field input:focus,.field select:focus,.field textarea:focus{
  border-color:var(--primary);
  box-shadow:0 0 0 3px var(--primary-50);
  background:#fff;
}
.field select option{background:#fff;color:var(--text)}
.form-row{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}

/* ── Table ── */
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{padding:10px 12px;border-bottom:1px solid var(--border);text-align:left}
th{
  color:var(--navy-800);font-size:11px;font-weight:700;
  text-transform:uppercase;letter-spacing:.07em;
  background:#eef2f8;border-bottom:2px solid var(--border-2);
}
tbody tr{transition:background .12s}
tbody tr:hover td{background:rgba(27,58,102,.04)}

/* ── Alerts ── */
.error  {background:var(--bad-bg);color:var(--bad);border:1px solid rgba(179,38,30,.28);
  padding:11px 14px;border-radius:8px;margin-bottom:16px;font-size:13.5px}
.success{background:var(--good-bg);color:var(--good);border:1px solid rgba(31,122,77,.28);
  padding:11px 14px;border-radius:8px;margin-bottom:16px;font-size:13.5px}

/* ── Progress bar ── */
.bar{display:flex;height:24px;background:#eef2f8;border-radius:8px;
  overflow:hidden;border:1px solid var(--border)}
.bar .seg{display:flex;align-items:center;justify-content:center;
  color:#fff;font-size:12px;font-weight:700;padding:0 8px}

/* ── Grade bar ── */
.grade-bar{display:flex;gap:6px;align-items:flex-end;height:160px;
  padding:8px 4px 0;border-bottom:1px solid var(--border-2)}
.grade-bar .col{flex:1;display:flex;flex-direction:column;align-items:center;
  gap:4px;font-size:11px;color:var(--muted)}
.grade-bar .col .bar2{width:100%;border-radius:6px 6px 0 0;min-height:4px}
.grade-bar .col .cnt{font-weight:700;color:var(--text);font-size:13px}
.grade-bar .col .lbl{margin-top:6px;font-weight:700;font-size:12px}

/* ── Chips ── */
.chip{
  display:inline-block;padding:3px 10px;border-radius:999px;
  font-size:12px;font-weight:600;
  background:var(--primary-50);color:var(--primary);
  border:1px solid rgba(27,58,102,.22);
}
.chip.warn{background:var(--warn-bg);color:var(--warn);border-color:rgba(184,145,47,.4)}
.chip.bad {background:var(--bad-bg);color:var(--bad);border-color:rgba(179,38,30,.28)}
.chip.good{background:var(--good-bg);color:var(--good);border-color:rgba(31,122,77,.28)}
.recent-card{
  background:linear-gradient(135deg,rgba(27,58,102,.04),rgba(184,145,47,.07))!important;
  border:1.5px solid rgba(184,145,47,.35)!important;
}
.recent-card h3{color:var(--navy-700)!important}
.chip.info{background:var(--info-bg);color:var(--info);border-color:rgba(47,85,151,.28)}

/* ── Grid ── */
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:18px}

/* ── Login card ── */
.center-screen{min-height:100vh;display:flex;align-items:center;
  justify-content:center;padding:24px;
  background:linear-gradient(160deg,var(--navy-900) 0%,var(--navy-700) 100%)}
.login-card{
  width:440px;max-width:100%;
  background:#fff;padding:40px;
  border-radius:16px;border:1px solid var(--border);
  border-top:4px solid var(--accent);
  box-shadow:0 24px 60px rgba(0,0,0,.35);
}
.login-card h2{font-size:24px;font-weight:800;margin-bottom:6px;color:var(--navy-800)}
.login-card .sub{color:var(--muted);font-size:13.5px;margin-bottom:24px}

/* ── Diag box ── */
.diag-box{background:var(--warn-bg);border:1px solid rgba(184,145,47,.4);
  border-radius:12px;padding:16px 20px;margin-bottom:18px}
.diag-title{font-weight:700;color:var(--warn);margin-bottom:8px;font-size:13px}
.diag-pre{margin:0;white-space:pre-wrap;word-break:break-word;
  font-family:'Consolas','Courier New',monospace;font-size:12px;
  color:var(--text);line-height:1.7}

/* ── Ref chips ── */
.ref-chips{display:flex;flex-wrap:wrap;gap:4px;margin-top:6px}

/* ── Modal ── */
.modal-backdrop{display:none;position:fixed;inset:0;
  background:rgba(15,35,64,.55);backdrop-filter:blur(4px);
  z-index:1000;align-items:center;justify-content:center}
.modal-backdrop.open{display:flex}
.modal-box{
  background:#fff;border:1px solid var(--border-2);
  border-radius:14px;padding:30px;
  width:min(580px,94vw);
  box-shadow:0 24px 60px rgba(15,35,64,.35);
  max-height:90vh;overflow-y:auto;
  position:relative;
}
.modal-box::before{
  content:'';position:absolute;top:0;left:0;right:0;height:3px;
  background:var(--grad-gold);border-radius:14px 14px 0 0;
}
.modal-box h3{margin:0 0 20px;color:var(--navy-800);font-size:17px;font-weight:700}
.modal-btns{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}
.dup-warn{color:var(--warn);font-size:12px;margin-top:3px;display:none}

/* ── Password meter ── */
.pwd-meter{display:flex;gap:4px;margin-top:6px}
.pwd-meter span{flex:1;height:4px;border-radius:2px;background:var(--border-2);transition:background .2s}
.pwd-tip{font-size:11.5px;color:var(--muted);margin-top:4px}

@media(max-width:900px){
  .sidebar{display:none}
  .stat-grid{grid-template-columns:repeat(2,1fr)}
  .form-row{grid-template-columns:1fr}
  .grid-2{grid-template-columns:1fr}
  .main{padding:16px}
}
"""

def render_admin(view, **ctx):
    college  = h(db_mod.get_setting(db(), "college_name", "College"))
    logo_url = url_for("asset_logo") if db_mod.get_setting(db(), "logo_b64") else ""
    logo_tag = f'<img src="{logo_url}">' if logo_url else ""

    if view == "login":
        err = f'<div class="error">{ctx["error"]}</div>' if ctx.get("error") else ""
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Admin · {college}</title><style>{ADMIN_CSS}</style></head>
        <body><div class="center-screen"><div class="login-card">
          <h2>Admin Sign In</h2>
          <p class="sub">Restricted area — authorized personnel only.</p>
          {err}
          <form method="post">
            <div class="field"><label>Username</label>
              <input name="username" autocomplete="username" required></div>
            <div class="field"><label>Password</label>
              <input name="password" type="password" autocomplete="current-password" required></div>
            <button class="btn" style="width:100%;justify-content:center" type="submit">Sign In</button>
          </form>
        </div></div></body></html>"""

    nav_items = [
        ("📊 Dashboard",   url_for("admin_dashboard"), "dashboard"),
        ("🔍 Analyzer",    url_for("admin_analyzer"),  "analyzer"),
        ("👥 Students",    url_for("admin_students"),  "students"),
        ("📚 Subjects",    url_for("admin_subjects"),  "subjects"),
        ("✏️  Marks Entry", url_for("admin_marks"),     "marks"),
        ("🔒 Security",    url_for("admin_security"),  "security"),
        ("⚙️  Settings",   url_for("admin_settings"),  "settings"),
    ]
    sidebar_links = "".join(
        f'<a href="{u}" class="{"active" if v==view else ""}">{label}</a>'
        for label,u,v in nav_items)

    flash = ctx.get("flash","")
    body  = ""

    # ── Dashboard ─────────────────────────────────────────────────────────
    if view == "dashboard":
        s=ctx["stats"]; pn=ctx["pass_n"]; fn=ctx["fail_n"]; tot=pn+fn or 1
        pp=round(pn*100/tot,1); fp=round(fn*100/tot,1)
        course_rows="".join(
            f"<tr><td>{h(c['course'])}</td><td>{c['pass']}</td><td>{c['fail']}</td>"
            f"<td><strong>{c['avg']}%</strong></td></tr>"
            for c in ctx["course_summary"]
        ) or "<tr><td colspan='4' style='color:var(--muted)'>No data yet</td></tr>"
        topper_rows="".join(
            f"<tr><td><span class='chip'>{h(t['sub_code'])}</span></td>"
            f"<td>{h(t['sub_name'])}</td><td>{h(t['topper'])}</td>"
            f"<td><strong>{t['marks']}</strong></td></tr>"
            for t in ctx["toppers"]
        ) or "<tr><td colspan='4' style='color:var(--muted)'>No data yet</td></tr>"
        body=f"""
        <div class="topbar"><h2>Dashboard</h2>
          <span style="color:var(--muted);font-size:13px">Signed in as
            <strong>{h(session.get("admin_user"))}</strong></span></div>
        {('<div class="success">'+h(flash)+'</div>') if flash else ''}
        <div class="stat-grid">
          <div class="stat"><div class="k">Total Students</div><div class="v">{s['students']}</div></div>
          <div class="stat"><div class="k">Total Subjects</div><div class="v">{s['subjects']}</div></div>
          <div class="stat"><div class="k">Marks Records</div><div class="v">{s['marks']}</div></div>
          <div class="stat"><div class="k">Password Changes</div><div class="v">{s['pwd_changes']}</div></div>
        </div>
        <div class="card"><h3>Pass / Fail Ratio</h3>
          <div class="bar">
            <div class="seg" style="width:{pp}%;background:linear-gradient(90deg,#1f7a4d,#2f7d5b)">&nbsp;{pn} Pass ({pp}%)</div>
            <div class="seg" style="width:{fp}%;background:linear-gradient(90deg,#8e1b15,#b3261e)">&nbsp;{fn} Fail ({fp}%)</div>
          </div>
        </div>
        <div class="grid-2">
          <div class="card"><h3>Performance by Course</h3>
            <table><thead><tr><th>Course</th><th>Pass</th><th>Fail</th><th>Avg %</th></tr></thead>
            <tbody>{course_rows}</tbody></table></div>
          <div class="card"><h3>🏆 Subject Toppers</h3>
            <table><thead><tr><th>Code</th><th>Subject</th><th>Topper</th><th>Marks</th></tr></thead>
            <tbody>{topper_rows}</tbody></table></div>
        </div>"""

    # ── Settings ──────────────────────────────────────────────────────────
    elif view == "settings":
        ip_val        = db_mod.get_setting(db(),"admin_allowed_ips","")
        active        = ", ".join(_allowed_entries())
        your_ip       = _client_ip()
        fl_text       = ctx.get("flash_text","")
        fl_type       = ctx.get("flash_type","ok")
        admin_uname   = ctx.get("admin_username","admin")

        if fl_text:
            flash_html = (f'<div class="success">{h(fl_text)}</div>' if fl_type=="ok"
                          else f'<div class="error">{h(fl_text)}</div>')
        else:
            flash_html = ""

        # Compute preview HTML before the f-string to avoid nested db() calls inside {}
        _bg_b64        = db_mod.get_setting(db(), "bg_b64")
        _bg_opac_float = int(ctx.get("bg_opacity","50")) / 100
        _bg_size       = ctx.get("bg_size","cover")
        _bg_url        = url_for("asset_bg")
        if _bg_b64:
            opac_preview_html = (
                f'<div id="opac-preview-img" style="position:absolute;inset:0;'
                f'background-image:url(\'{_bg_url}\');'
                f'background-size:{_bg_size};background-position:center;'
                f'background-repeat:no-repeat;'
                f'opacity:{_bg_opac_float:.2f};transition:opacity .15s ease"></div>'
                '<div style="position:absolute;inset:0;display:flex;align-items:center;'
                'justify-content:center;gap:28px;font-size:13px;font-weight:600;color:#1a2233;">'
                '<span>&#128100; Rahul Sharma</span>'
                '<span style="color:#1b3a66;font-family:monospace">CS101</span>'
                '<span>SGPA: <strong>8.5</strong></span>'
                '<span style="background:rgba(31,122,77,.10);color:#1f7a4d;padding:2px 10px;border-radius:6px">PASS</span>'
                '</div>'
            )
        else:
            opac_preview_html = (
                '<div style="display:flex;align-items:center;justify-content:center;'
                'height:100%;color:var(--muted);font-size:13px;gap:8px">'
                '&#128444; Upload a background image above to see the live preview'
                '</div>'
            )

        body=f"""
        <div class="topbar"><h2>Settings</h2></div>
        {flash_html}
        <style>
          .pwd-meter{{display:flex;gap:4px;margin-top:6px}}
          .pwd-meter span{{flex:1;height:4px;border-radius:2px;background:var(--border);transition:background .2s}}
          .pwd-tip{{font-size:11.5px;color:var(--muted);margin-top:4px}}
        </style>

        <div class="card"><h3>🏫 College Branding</h3>
          <form method="post" enctype="multipart/form-data">
            <input type="hidden" name="_action" value="branding">
            <div class="form-row">
              <div class="field"><label>College Name</label>
                <input name="college_name" value="{college}" required></div>
              <div class="field"><label>College Logo (image file)</label>
                <input type="file" name="logo" accept="image/*"></div>
              <div class="field"><label>Marksheet Background (image file)</label>
                <input type="file" name="bg" accept="image/*"></div>
            </div>

            <!-- ══ Background Visibility Progress Bar ══ -->
            <div style="margin:22px 0 24px">
              <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px">
                <label style="font-size:11.5px;color:var(--muted);font-weight:700;
                  text-transform:uppercase;letter-spacing:.07em">
                  &#127912; Marksheet Background Visibility
                </label>
                <!-- Big percentage badge -->
                <div id="opac-badge" style="
                  min-width:70px;padding:4px 14px;border-radius:999px;
                  background:var(--grad);
                  font-size:15px;font-weight:800;color:#fff;
                  text-align:center;
                  box-shadow:0 4px 12px rgba(79,70,229,.4);
                  transition:background .2s">
                  {ctx.get('bg_opacity','50')}%
                </div>
              </div>

              <!-- ── Progress bar + buttons ── -->
              <div style="display:flex;align-items:center;gap:12px">

                <!-- Minus button -->
                <button type="button" id="opac-minus"
                  onclick="opacStep(-5)"
                  style="width:36px;height:36px;border-radius:50%;
                    background:var(--surface);border:1.5px solid var(--border);
                    color:var(--text);font-size:18px;font-weight:700;
                    cursor:pointer;display:flex;align-items:center;justify-content:center;
                    flex-shrink:0;transition:background .15s">&#8722;</button>

                <!-- Track -->
                <div style="flex:1;position:relative">
                  <!-- Background track -->
                  <div style="height:12px;border-radius:6px;background:var(--surface);
                    border:1px solid var(--border);overflow:visible;position:relative">

                    <!-- Filled portion -->
                    <div id="opac-fill" style="
                      height:100%;border-radius:6px;
                      background:var(--grad);
                      width:{ctx.get('bg_opacity','50')}%;
                      transition:width .12s ease;
                      box-shadow:0 2px 8px rgba(79,70,229,.35)">
                    </div>

                    <!-- Step markers at 0 25 50 75 100 -->
                    {"".join(
                      f'<div style="position:absolute;top:-4px;'
                      f'left:{p}%;transform:translateX(-50%);'
                      f'width:4px;height:20px;border-radius:2px;'
                      f'background:rgba(255,255,255,.25);pointer-events:none"></div>'
                      for p in [25, 50, 75]
                    )}

                    <!-- Draggable thumb (hidden native range, visible custom thumb) -->
                    <input type="range" id="bg-opacity-slider" name="bg_opacity"
                      min="0" max="100" step="1"
                      value="{ctx.get('bg_opacity','50')}"
                      oninput="opacChange(this.value)"
                      style="position:absolute;inset:0;width:100%;height:100%;
                        opacity:0;cursor:pointer;margin:0;z-index:5">

                    <!-- Custom thumb dot -->
                    <div id="opac-thumb" style="
                      position:absolute;top:50%;
                      left:{ctx.get('bg_opacity','50')}%;
                      transform:translate(-50%,-50%);
                      width:24px;height:24px;border-radius:50%;
                      background:#fff;
                      border:3px solid var(--indigo);
                      box-shadow:0 2px 10px rgba(79,70,229,.5);
                      pointer-events:none;z-index:4;
                      transition:left .12s ease">
                    </div>
                  </div>

                  <!-- Step labels below track -->
                  <div style="display:flex;justify-content:space-between;
                    margin-top:6px;font-size:10.5px;color:var(--muted)">
                    <span>0%<br>Hidden</span>
                    <span style="text-align:center">25%<br>Subtle</span>
                    <span style="text-align:center">50%<br>&#11088; Default</span>
                    <span style="text-align:center">75%<br>Strong</span>
                    <span style="text-align:right">100%<br>Full</span>
                  </div>
                </div>

                <!-- Plus button -->
                <button type="button" id="opac-plus"
                  onclick="opacStep(5)"
                  style="width:36px;height:36px;border-radius:50%;
                    background:var(--surface);border:1.5px solid var(--border);
                    color:var(--text);font-size:18px;font-weight:700;
                    cursor:pointer;display:flex;align-items:center;justify-content:center;
                    flex-shrink:0;transition:background .15s">&#43;</button>
              </div>

              <!-- Status bar -->
              <div id="opac-status" style="
                display:flex;align-items:center;gap:8px;
                margin-top:10px;padding:8px 14px;border-radius:10px;
                background:rgba(16,185,129,.10);border:1px solid rgba(16,185,129,.25);
                font-size:12.5px;color:#1f7a4d;transition:background .2s,color .2s">
                <span id="opac-status-icon">✅</span>
                <span id="opac-status-text">Good visibility — recommended range (25%–50%)</span>
              </div>

              <!-- Live preview -->
              <div style="margin-top:14px">
                <div style="font-size:11.5px;color:var(--muted);font-weight:600;
                  text-transform:uppercase;letter-spacing:.05em;margin-bottom:8px">
                  &#128065; Live Preview
                </div>
                <div style="position:relative;height:90px;border-radius:14px;
                  border:1px solid var(--border);overflow:hidden;background:#f8fafc">
                  {opac_preview_html}
                </div>
              </div>
            </div>
            <!-- ════════════════════════════════════ -->

            <!-- ══ Background Size (A4) ══ -->
            <div style="margin:22px 0 24px">
              <label style="font-size:11.5px;color:var(--muted);font-weight:700;
                text-transform:uppercase;letter-spacing:.07em;display:block;margin-bottom:12px">
                &#128441; Marksheet Background Size
              </label>
              <div style="display:flex;gap:12px;flex-wrap:wrap">
                <label style="flex:1;min-width:220px;display:flex;gap:10px;align-items:flex-start;
                  padding:14px 16px;border-radius:12px;cursor:pointer;
                  border:1.5px solid {"var(--primary)" if _bg_size=="cover" else "var(--border)"};
                  background:{"var(--primary-50)" if _bg_size=="cover" else "var(--surface)"}">
                  <input type="radio" name="bg_size" value="cover"
                    {"checked" if _bg_size=="cover" else ""}
                    onchange="bgSizeChange('cover')" style="margin-top:3px">
                  <span>
                    <strong style="font-size:13.5px">A4 — Fill (recommended)</strong><br>
                    <span style="font-size:12px;color:var(--muted)">
                      Fills the entire A4 page edge-to-edge. Default.
                    </span>
                  </span>
                </label>
                <label style="flex:1;min-width:220px;display:flex;gap:10px;align-items:flex-start;
                  padding:14px 16px;border-radius:12px;cursor:pointer;
                  border:1.5px solid {"var(--primary)" if _bg_size=="contain" else "var(--border)"};
                  background:{"var(--primary-50)" if _bg_size=="contain" else "var(--surface)"}">
                  <input type="radio" name="bg_size" value="contain"
                    {"checked" if _bg_size=="contain" else ""}
                    onchange="bgSizeChange('contain')" style="margin-top:3px">
                  <span>
                    <strong style="font-size:13.5px">A4 — Fit (no cropping)</strong><br>
                    <span style="font-size:12px;color:var(--muted)">
                      Shows the full image within the A4 page without cropping.
                    </span>
                  </span>
                </label>
              </div>
              <p style="color:var(--muted);font-size:12px;margin-top:10px">
                &#128161; This size applies automatically to every student's marksheet —
                on screen, in print, and when saved as a PDF.
              </p>
            </div>
            <!-- ════════════════════════════════════ -->

            <button class="btn" type="submit" style="margin-top:4px">&#128190; Save Branding</button>
          </form>
          <script>
          function opacChange(v) {{
            v = Math.max(0, Math.min(100, parseInt(v) || 0));
            document.getElementById('bg-opacity-slider').value = v;

            /* Badge */
            var badge = document.getElementById('opac-badge');
            badge.textContent = v + '%';

            /* Fill bar */
            document.getElementById('opac-fill').style.width = v + '%';

            /* Thumb */
            document.getElementById('opac-thumb').style.left = v + '%';

            /* Live preview image */
            var prev = document.getElementById('opac-preview-img');
            if (prev) prev.style.opacity = (v / 100).toFixed(2);

            /* Status bar */
            var icon = document.getElementById('opac-status-icon');
            var text = document.getElementById('opac-status-text');
            var bar  = document.getElementById('opac-status');
            var fillEl = document.getElementById('opac-fill');

            if (v === 0) {{
              icon.textContent = '🚫';
              text.textContent = 'Background is hidden — image will not appear on marksheet';
              bar.style.background  = 'rgba(239,68,68,.10)';
              bar.style.border      = '1px solid rgba(239,68,68,.3)';
              bar.style.color       = '#b3261e';
              fillEl.style.background = '#b3261e';
              badge.style.background  = '#b3261e';
            }} else if (v <= 20) {{
              icon.textContent = '🔅';
              text.textContent = 'Very faint — barely visible as a watermark';
              bar.style.background  = 'rgba(6,182,212,.10)';
              bar.style.border      = '1px solid rgba(6,182,212,.3)';
              bar.style.color       = 'var(--cyan-2)';
              fillEl.style.background = '#b8912f';
              badge.style.background  = '#b8912f';
            }} else if (v <= 50) {{
              icon.textContent = '✅';
              text.textContent = 'Good visibility — recommended range (25%–50%)';
              bar.style.background  = 'rgba(16,185,129,.10)';
              bar.style.border      = '1px solid rgba(16,185,129,.3)';
              bar.style.color       = '#1f7a4d';
              fillEl.style.background = 'linear-gradient(135deg,#15305a,#2b5290)';
              badge.style.background  = 'linear-gradient(135deg,#15305a,#2b5290)';
            }} else if (v <= 75) {{
              icon.textContent = '⚠️';
              text.textContent = 'High visibility — text may be harder to read';
              bar.style.background  = 'rgba(245,158,11,.10)';
              bar.style.border      = '1px solid rgba(245,158,11,.3)';
              bar.style.color       = 'var(--gold)';
              fillEl.style.background = '#b8912f';
              badge.style.background  = '#b8912f';
            }} else {{
              icon.textContent = '🔴';
              text.textContent = 'Very high — background may overpower the marksheet content';
              bar.style.background  = 'rgba(239,68,68,.10)';
              bar.style.border      = '1px solid rgba(239,68,68,.3)';
              bar.style.color       = '#b3261e';
              fillEl.style.background = '#b3261e';
              badge.style.background  = '#b3261e';
            }}

            /* Disable +/- at bounds */
            document.getElementById('opac-minus').disabled = (v <= 0);
            document.getElementById('opac-plus').disabled  = (v >= 100);
          }}

          function opacStep(delta) {{
            var sl = document.getElementById('bg-opacity-slider');
            var newVal = Math.max(0, Math.min(100, parseInt(sl.value) + delta));
            opacChange(newVal);
          }}

          function bgSizeChange(v) {{
            var prev = document.getElementById('opac-preview-img');
            if (prev) prev.style.backgroundSize = v;
            /* Highlight the selected card */
            document.querySelectorAll('input[name="bg_size"]').forEach(function(r) {{
              var card = r.closest('label');
              if (!card) return;
              card.style.borderColor = r.checked ? 'var(--primary)' : 'var(--border)';
              card.style.background  = r.checked ? 'var(--primary-50)' : 'var(--surface)';
            }});
          }}

          /* Run on page load */
          (function() {{
            opacChange(document.getElementById('bg-opacity-slider').value);
          }})();
          </script>
        </div>

        <div class="card"><h3>🔑 Admin Account</h3>
          <div style="background:rgba(99,102,241,.08);border:1px solid var(--border);
            border-radius:12px;padding:14px 18px;margin-bottom:18px;
            display:flex;align-items:center;gap:14px">
            <div style="width:44px;height:44px;border-radius:50%;
              background:var(--grad);display:flex;align-items:center;
              justify-content:center;font-size:20px;flex-shrink:0">👤</div>
            <div>
              <div style="font-weight:700;font-size:15px;color:var(--text)">{h(admin_uname)}</div>
              <div style="color:var(--muted);font-size:13px">Administrator · Currently signed in</div>
            </div>
          </div>
          <h3 style="font-size:14px;margin-bottom:14px;color:var(--cyan-2)">Change Admin Password</h3>
          <form method="post" id="pwd-form" autocomplete="off">
            <input type="hidden" name="_action" value="password">
            <div class="form-row">
              <div class="field">
                <label>Current Password</label>
                <div style="position:relative">
                  <input id="cur-pwd" name="current_password" type="password"
                    autocomplete="current-password" required
                    style="padding-right:44px;width:100%">
                  <button type="button" onclick="togglePwd('cur-pwd',this)"
                    style="position:absolute;right:10px;top:50%;transform:translateY(-50%);
                      background:none;border:0;cursor:pointer;color:var(--muted);font-size:16px">👁</button>
                </div>
              </div>
              <div class="field">
                <label>New Password</label>
                <div style="position:relative">
                  <input id="new-pwd" name="new_password" type="password"
                    autocomplete="new-password" minlength="6" required
                    oninput="checkStrength(this.value)"
                    style="padding-right:44px;width:100%">
                  <button type="button" onclick="togglePwd('new-pwd',this)"
                    style="position:absolute;right:10px;top:50%;transform:translateY(-50%);
                      background:none;border:0;cursor:pointer;color:var(--muted);font-size:16px">👁</button>
                </div>
                <div class="pwd-meter">
                  <span id="pm1"></span><span id="pm2"></span>
                  <span id="pm3"></span><span id="pm4"></span>
                </div>
                <div id="pwd-tip" class="pwd-tip">Min 6 characters</div>
              </div>
              <div class="field">
                <label>Confirm New Password</label>
                <div style="position:relative">
                  <input id="conf-pwd" name="confirm_password" type="password"
                    autocomplete="new-password" minlength="6" required
                    oninput="checkMatch()"
                    style="padding-right:44px;width:100%">
                  <button type="button" onclick="togglePwd('conf-pwd',this)"
                    style="position:absolute;right:10px;top:50%;transform:translateY(-50%);
                      background:none;border:0;cursor:pointer;color:var(--muted);font-size:16px">👁</button>
                </div>
                <div id="match-tip" class="pwd-tip"></div>
              </div>
            </div>
            <button class="btn" type="submit" id="pwd-save-btn">Update Password</button>
          </form>
          <script>
          function togglePwd(id,btn){{
            var inp=document.getElementById(id);
            var show=inp.type==='password';
            inp.type=show?'text':'password';
            btn.textContent=show?'🙈':'👁';
          }}
          function checkStrength(v){{
            var bars=[document.getElementById('pm1'),document.getElementById('pm2'),
                      document.getElementById('pm3'),document.getElementById('pm4')];
            var tip=document.getElementById('pwd-tip');
            var score=0;
            if(v.length>=6) score++;
            if(v.length>=10) score++;
            if(/[A-Z]/.test(v)&&/[a-z]/.test(v)) score++;
            if(/[0-9]/.test(v)&&/[^A-Za-z0-9]/.test(v)) score++;
            var colors=['','#b3261e','#b8912f','#2f7d5b','#1b3a66'];
            var labels=['','Weak','Fair','Strong','Very strong'];
            bars.forEach(function(b,i){{b.style.background=i<score?colors[score]:'';}});
            tip.textContent=v.length===0?'Min 6 characters':labels[score]||'Weak';
            tip.style.color=colors[score]||'var(--muted)';
          }}
          function checkMatch(){{
            var n=document.getElementById('new-pwd').value;
            var c=document.getElementById('conf-pwd').value;
            var t=document.getElementById('match-tip');
            if(!c){{t.textContent='';return;}}
            t.textContent=n===c?'✅ Passwords match':'❌ Does not match';
            t.style.color=n===c?'#1f7a4d':'#b3261e';
          }}
          document.getElementById('pwd-form').onsubmit=function(e){{
            var n=document.getElementById('new-pwd').value;
            var c=document.getElementById('conf-pwd').value;
            if(n!==c){{e.preventDefault();alert('New password and confirmation do not match.');}}
          }};
          </script>
        </div>

        <div class="card"><h3>🔒 Admin IP Restriction</h3>
          <p style="color:var(--muted);font-size:13px;margin-bottom:14px">
            Comma-separated IPs or CIDR ranges allowed to access this portal.
            Leave blank to default to localhost only.
          </p>
          <form method="post" enctype="multipart/form-data">
            <input type="hidden" name="_action" value="ip">
            <div class="field"><label>Allowed IPs / CIDR Ranges</label>
              <input name="admin_allowed_ips" value="{h(ip_val)}"
                placeholder="127.0.0.1, 192.168.1.0/24"></div>
            <p style="color:var(--muted);font-size:12.5px;margin-bottom:12px">
              Active: <span class="chip">{h(active or 'none')}</span> &nbsp;
              Your IP: <span class="chip warn">{h(your_ip or 'unknown')}</span>
            </p>
            <button class="btn" type="submit">Save Access Rules</button>
          </form>
          <p style="color:#b3261e;font-size:12px;margin-top:12px">
            ⚠️ If your IP is not on the list after saving, you'll be locked out.
          </p>
        </div>

        <div class="card"><h3>🖼 Current Assets</h3>
          <div style="display:flex;gap:28px;flex-wrap:wrap;align-items:flex-start">
            <div>
              <div style="color:var(--muted);font-size:11px;margin-bottom:8px;
                text-transform:uppercase;letter-spacing:.06em">Logo</div>
              {('<img src="'+url_for('asset_logo')+'" style="height:80px;background:#fff;padding:8px;border-radius:10px">') if db_mod.get_setting(db(),'logo_b64') else '<span style="color:var(--muted)">None uploaded</span>'}
            </div>
            <div>
              <div style="color:var(--muted);font-size:11px;margin-bottom:8px;
                text-transform:uppercase;letter-spacing:.06em">Marksheet Background</div>
              {('<img src="'+url_for('asset_bg')+'" style="height:80px;border-radius:10px;object-fit:cover">') if db_mod.get_setting(db(),'bg_b64') else '<span style="color:var(--muted)">None uploaded</span>'}
            </div>
          </div>
        </div>"""

    # ── Subjects ──────────────────────────────────────────────────────────
    elif view == "subjects":
        fl_text = ctx.get("flash_text","")
        fl_type = ctx.get("flash_type","ok")
        if fl_text:
            if fl_type == "ok":
                flash_html = f'<div class="success">{h(fl_text)}</div>'
            elif fl_type == "error":
                flash_html = f'<div class="error">{h(fl_text)}</div>'
            else:
                safe = fl_text.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
                flash_html = f'<div class="diag-box"><div class="diag-title">Diagnosis</div><pre class="diag-pre">{safe}</pre></div>'
        else:
            flash_html = ""

        def _s(v): return str(v or "").lower()
        sub_rows = "".join(
            f"""<tr data-search="{h(_s(r['course']))} {h(_s(r['sub_code']))} {h(_s(r['sub_name']))}">
              <td><input type="checkbox" class="sub-row-cb" value="{r['id']}"
                onclick="subUpdateBulkBar()"></td>
              <td>{h(r['course'])}</td><td>{r['semester']}</td>
              <td><span class='chip'>{h(r['sub_code'])}</span></td>
              <td>{h(r['sub_name'])}</td><td>{r['credits']}</td>
              <td style="white-space:nowrap;display:flex;gap:6px">
                <button class="btn sm" type="button" onclick="openSubEdit({r['id']},'{_jsq(r['course'])}',
                  {r['semester']},'{_jsq(r['sub_code'])}','{_jsq(r['sub_name'])}',{r['credits']})">
                  ✏️ Edit</button>
                <form method="post" action="{url_for('admin_subject_delete',sid=r['id'])}"
                  onsubmit="return confirm('Delete {_jsq(r['sub_code'])}?')" style="margin:0">
                  <button class="btn danger sm">🗑 Delete</button>
                </form>
              </td></tr>"""
            for r in ctx["subjects"]
        ) or "<tr><td colspan='7' style='color:var(--muted)'>No subjects yet.</td></tr>"

        total_sub = len(ctx["subjects"])
        recent_sub_rows = "".join(
            f"<tr><td><span class='chip'>{h(r['sub_code'])}</span></td>"
            f"<td>{h(r['sub_name'])}</td><td>{h(r['course'])}</td>"
            f"<td>{r['semester']}</td><td>{r['credits']}</td></tr>"
            for r in ctx.get("recent_subs",[])
        ) or "<tr><td colspan='5' style='color:var(--muted);text-align:center'>No subjects yet</td></tr>"
        # recent_sub_html is now embedded inline after the table
        body = f"""
        <div class="topbar"><h2>Subjects</h2>
          <span style="color:var(--muted);font-size:13px">{total_sub} subject(s) registered</span>
        </div>
        {flash_html}
        <style>
          .diag-box{{background:rgba(245,158,11,.10);border:1px solid rgba(245,158,11,.35);
            border-radius:12px;padding:16px 20px;margin-bottom:18px}}
          .diag-title{{font-weight:700;color:#b8912f;margin-bottom:8px;font-size:13px}}
          .diag-pre{{margin:0;white-space:pre-wrap;word-break:break-word;
            font-family:'Consolas','Courier New',monospace;font-size:12px;
            color:var(--text);line-height:1.7}}
          .modal-backdrop{{display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);
            backdrop-filter:blur(4px);z-index:1000;align-items:center;justify-content:center}}
          .modal-backdrop.open{{display:flex}}
          .modal-box{{background:var(--card);border:1px solid var(--border);border-radius:18px;
            padding:28px;width:min(500px,92vw);box-shadow:0 24px 64px rgba(0,0,0,.5)}}
          .modal-box h3{{margin:0 0 18px;color:var(--cyan-2);font-size:16px}}
          .modal-btns{{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}}
          .recent-card{{background:linear-gradient(135deg,rgba(6,182,212,.07),rgba(79,70,229,.07));
            border:1.5px solid rgba(6,182,212,.25)!important}}
          .recent-card h3{{color:#1b3a66!important}}
        </style>

        <div class="grid-2">
          <div class="card"><h3>Add Single Subject</h3>
            <form method="post">
              <div class="field"><label>Course / Program</label>
                <input name="course" required placeholder="e.g. B.Sc Computer Science"></div>
              <div class="form-row" style="grid-template-columns:1fr 1fr 1fr">
                <div class="field"><label>Semester</label>
                  <input name="semester" type="number" min="1" max="12" value="1" required></div>
                <div class="field"><label>Credits</label>
                  <input name="credits" type="number" step="0.5" value="4" min="0.5" required></div>
                <div class="field"><label>Academic Year</label>
                  <select name="academic_year">
                    <option value="2023-24">2023-24</option>
                    <option value="2024-25">2024-25</option>
                    <option value="2025-26" selected>2025-26</option>
                    <option value="2026-27">2026-27</option>
                  </select>
                </div>
              </div>
              <div class="form-row" style="grid-template-columns:1fr 2fr">
                <div class="field"><label>Subject Code</label>
                  <input name="sub_code" required placeholder="CS101"></div>
                <div class="field"><label>Subject Name</label>
                  <input name="sub_name" required placeholder="Programming Fundamentals"></div>
              </div>
              <div style="display:flex;gap:8px">
                <button class="btn" type="submit" style="flex:1;justify-content:center">Add Subject</button>
                <button class="btn ghost" type="reset"
                  style="padding:10px 18px;white-space:nowrap"
                  title="Clear all fields">&#10006; Reset</button>
              </div>
            </form>
          </div>
          <div class="card">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px">
              <h3 style="margin:0">Bulk Upload Subjects</h3>
              <a href="{url_for('admin_subjects_sample_csv')}" class="btn ghost sm">⬇ Template</a>
            </div>
            <p style="color:var(--muted);font-size:13px;margin-bottom:12px">
              Columns: <code style="font-size:12px">course, semester, sub_code, sub_name, credits</code><br>
              Formats: <span class="chip">.csv</span> <span class="chip">.xlsx</span> <span class="chip">.txt</span>
            </p>
            <form method="post" action="{url_for('admin_subjects_bulk')}" enctype="multipart/form-data">
              <div class="field"><label>Choose File</label>
                <input type="file" name="file" accept=".csv,.xlsx,.txt" required></div>
              <button class="btn" type="submit" style="width:100%;justify-content:center">Upload &amp; Import</button>
            </form>
          </div>
        </div>

        <!-- ═══ LATEST SUBJECT ADDITIONS — placed before All Subjects table ═══ -->
        <div class="card" style="border:1.5px solid rgba(6,182,212,.3);
          background:linear-gradient(135deg,rgba(6,182,212,.07),rgba(79,70,229,.07))">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px">
            <h3 style="margin:0;color:var(--cyan-2)">&#128336; Latest Subject Additions
              <span id="rsub-label" style="font-size:12px;font-weight:400;color:var(--muted);margin-left:6px">
                — showing {min(2,len(ctx.get("recent_subs",[]))) or 0} of {len(ctx.get("recent_subs",[]))}
              </span>
            </h3>
            <span style="font-size:12px;color:var(--muted)">{total_sub} total subjects</span>
          </div>
          <div style="overflow-x:auto">
          <table style="font-size:13px"><thead><tr>
            <th>#</th><th>Code</th><th>Subject Name</th><th>Course</th><th>Sem</th><th>Credits</th>
          </tr></thead>
          <tbody id="rsub-tbody">
          {"".join(
            "<tr class='rsub-row' style='background:rgba(6,182,212,.04);display:"
            +("" if i<2 else "none")+"'>"
            +f"<td style='color:var(--muted);font-size:11px'>{i+1}</td>"
            +f"<td><span class='chip'>{h(r['sub_code'])}</span></td>"
            +f"<td><strong>{h(r['sub_name'])}</strong></td>"
            +f"<td style='max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'>{h(r['course'])}</td>"
            +f"<td>{r['semester']}</td><td>{r['credits']}</td></tr>"
            for i,r in enumerate(ctx.get("recent_subs",[]))
          ) or "<tr><td colspan='6' style='color:var(--muted);padding:16px;text-align:center'>No subjects added yet.</td></tr>"}
          </tbody></table></div>
          <div id="rsub-btn-row" style="display:flex;gap:8px;margin-top:12px">
            {('<button class="btn ghost sm" id="rsub-show-btn" '
              'onclick="rsubShowMore()" '
              'style="flex:1;justify-content:center">&#9660; Show More</button>'
              '<button class="btn ghost sm" id="rsub-close-btn" '
              'onclick="rsubShowLess()" '
              'style="flex:1;justify-content:center;display:none">&#9650; Show Less</button>')
            if len(ctx.get("recent_subs",[])) > 2 else ""}
          </div>
        </div>
        <script>
        function rsubShowMore(){{
          document.querySelectorAll('.rsub-row').forEach(function(r){{r.style.display='';}});
          document.getElementById('rsub-show-btn').style.display='none';
          document.getElementById('rsub-close-btn').style.display='';
          document.getElementById('rsub-label').textContent=' — showing all {len(ctx.get("recent_subs",[]))}';
        }}
        function rsubShowLess(){{
          document.querySelectorAll('.rsub-row').forEach(function(r,i){{r.style.display=i<2?'':'none';}});
          document.getElementById('rsub-show-btn').style.display='';
          document.getElementById('rsub-close-btn').style.display='none';
          document.getElementById('rsub-label').textContent=' — showing {min(2,len(ctx.get("recent_subs",[]))) or 0} of {len(ctx.get("recent_subs",[]))}';
        }}
        </script>

        <div class="card">          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:8px">
            <h3 style="margin:0">All Subjects ({total_sub})</h3>
            <input id="sub-search" type="search" placeholder="&#128269; Search by code, name or course..."
              oninput="filterTable('sub-search','sub-tbody');subUpdateBulkBar()"
              style="padding:9px 14px;border:1.5px solid var(--border);border-radius:10px;
                background:var(--surface);color:var(--text);font-size:15px;outline:none;width:360px">
          </div>
          <div id="sub-bulk-bar" style="display:none;align-items:center;gap:12px;
            background:var(--bad-bg);border:1px solid rgba(179,38,30,.28);
            border-radius:10px;padding:10px 14px;margin-bottom:12px">
            <span style="font-size:13.5px;font-weight:600;color:var(--bad)">
              <strong id="sub-bulk-count">0</strong> selected
            </span>
            <button class="btn danger sm" type="button"
              onclick="subBulkDelete()">🗑 Delete Selected</button>
            <button class="btn ghost sm" type="button"
              onclick="subClearSelection()" style="margin-left:auto">✕ Clear</button>
          </div>
          <form id="sub-bulk-form" method="post" action="{url_for('admin_subjects_bulk_delete')}"
            style="display:none"></form>
          <div style="overflow-x:auto">
          <table><thead><tr>
            <th style="width:32px"><input type="checkbox" id="sub-select-all"
              onclick="subToggleAll(this)" title="Select all visible"></th>
            <th>Course</th><th>Semester</th><th>Code</th>
            <th>Name</th><th>Credits</th><th>Actions</th></tr></thead>
          <tbody id="sub-tbody">{sub_rows}</tbody></table></div>
        </div>

        <!-- Edit Subject Modal -->
        <div id="sub-modal" class="modal-backdrop" onclick="if(event.target===this)closeSubEdit()">
          <div class="modal-box">
            <h3>✏️ Edit Subject</h3>
            <form id="sub-edit-form" method="post">
              <div class="field"><label>Course / Program</label>
                <input id="se-course" name="course" required></div>
              <div class="form-row" style="grid-template-columns:1fr 1fr">
                <div class="field"><label>Semester</label>
                  <input id="se-semester" name="semester" type="number" min="1" max="12" required></div>
                <div class="field"><label>Credits</label>
                  <input id="se-credits" name="credits" type="number" step="0.5" min="0.5" required></div>
              </div>
              <div class="form-row" style="grid-template-columns:1fr 2fr">
                <div class="field"><label>Subject Code</label>
                  <input id="se-code" name="sub_code" required></div>
                <div class="field"><label>Subject Name</label>
                  <input id="se-name" name="sub_name" required></div>
              </div>
              <div class="modal-btns">
                <button type="button" class="btn ghost sm" onclick="closeSubEdit()">Cancel</button>
                <button class="btn sm" type="submit">Save Changes</button>
              </div>
            </form>
          </div>
        </div>

        <script>
        function filterTable(inputId, tbodyId){{
          var q=document.getElementById(inputId).value.toLowerCase();
          var rows=document.getElementById(tbodyId).querySelectorAll('tr[data-search]');
          rows.forEach(function(r){{r.style.display=r.dataset.search.includes(q)?'':'none'}});
        }}
        function openSubEdit(id,course,sem,code,name,credits){{
          document.getElementById('sub-edit-form').action='{url_for("admin_subject_update",sid=0)}'.replace('/0','/'+id);
          document.getElementById('se-course').value=course;
          document.getElementById('se-semester').value=sem;
          document.getElementById('se-code').value=code;
          document.getElementById('se-name').value=name;
          document.getElementById('se-credits').value=credits;
          document.getElementById('sub-modal').classList.add('open');
        }}
        function closeSubEdit(){{document.getElementById('sub-modal').classList.remove('open')}}

        /* ── Bulk delete (only rows currently visible / not filtered out) ── */
        function subChecked(){{
          return Array.prototype.slice.call(document.querySelectorAll('.sub-row-cb:checked'))
            .filter(function(cb){{return cb.closest('tr').style.display!=='none';}});
        }}
        function subUpdateBulkBar(){{
          var n=subChecked().length;
          document.getElementById('sub-bulk-count').textContent=n;
          document.getElementById('sub-bulk-bar').style.display=n>0?'flex':'none';
          var visible=Array.prototype.slice.call(document.querySelectorAll('#sub-tbody tr[data-search]'))
            .filter(function(r){{return r.style.display!=='none';}});
          document.getElementById('sub-select-all').checked=
            visible.length>0 && visible.every(function(r){{return r.querySelector('.sub-row-cb').checked;}});
        }}
        function subToggleAll(master){{
          document.querySelectorAll('#sub-tbody tr[data-search]').forEach(function(r){{
            if(r.style.display==='none') return;   // respect the search filter
            r.querySelector('.sub-row-cb').checked=master.checked;
          }});
          subUpdateBulkBar();
        }}
        function subClearSelection(){{
          document.querySelectorAll('.sub-row-cb').forEach(function(cb){{cb.checked=false;}});
          document.getElementById('sub-select-all').checked=false;
          subUpdateBulkBar();
        }}
        function subBulkDelete(){{
          var cbs=subChecked();
          if(cbs.length===0) return;
          if(!confirm('Delete '+cbs.length+' selected subject(s)? Marks entered for them will be deleted too. This cannot be undone.')) return;
          var f=document.getElementById('sub-bulk-form'); f.innerHTML='';
          cbs.forEach(function(cb){{
            var i=document.createElement('input'); i.type='hidden';
            i.name='subject_ids'; i.value=cb.value; f.appendChild(i);
          }});
          f.submit();
        }}
        </script>

"""
    # ── Students ──────────────────────────────────────────────────────────
    elif view == "students":
        fl_text = ctx.get("flash_text","")
        fl_type = ctx.get("flash_type","ok")
        if fl_text:
            if fl_type == "ok":
                flash_html = f'<div class="success">{h(fl_text)}</div>'
            elif fl_type == "error":
                flash_html = f'<div class="error">{h(fl_text)}</div>'
            else:
                safe = fl_text.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
                flash_html = f'<div class="diag-box"><div class="diag-title">Diagnosis</div><pre class="diag-pre">{safe}</pre></div>'
        else:
            flash_html = ""

        def _s(v):   return str(v or "").lower()
        st_rows = "".join(
            f"""<tr data-search="{h(_s(r['student_id']))} {h(_s(r['full_name']))} {h(_s(r['course']))} {h(_s(r['seat_no']))}">
              <td><input type="checkbox" class="stu-row-cb" name="student_ids" value="{r['id']}"
                onclick="stuUpdateBulkBar()"></td>
              <td><span class="chip">{h(r['student_id'])}</span></td>
              <td>{h(r['seat_no'])}</td><td>{h(r['full_name'])}</td>
              <td>{h(r['mother_name'])}</td><td>{h(r['course'])}</td>
              <td>{r['semester']}</td><td>{h(r['email'] or '—')}</td>
              <td style="white-space:nowrap;display:flex;gap:6px">
                <button class="btn sm" type="button" onclick="openStuEdit({r['id']},'{_jsq(r['student_id'])}',
                  '{_jsq(r['seat_no'])}','{_jsq(r['full_name'])}','{_jsq(r['mother_name'])}',
                  '{_jsq(r['course'])}',{r['semester']},'{_jsq(r['email'])}')">
                  ✏️ Edit</button>
                <button class="btn danger sm" type="button"
                  onclick="stuDeleteOne({r['id']},'{_jsq(r['full_name'])}')">🗑 Delete</button>
              </td></tr>"""
            for r in ctx["students"]
        ) or "<tr><td colspan='9' style='color:var(--muted)'>No students yet.</td></tr>"

        total_stu = len(ctx["students"])
        recent_stu_rows = "".join(
            f"<tr><td><span class='chip'>{h(r['student_id'])}</span></td>"
            f"<td>{h(r['seat_no'])}</td><td>{h(r['full_name'])}</td>"
            f"<td>{h(r['course'])}</td><td>{r['semester']}</td></tr>"
            for r in ctx.get("recent_stus",[])
        ) or "<tr><td colspan='5' style='color:var(--muted);text-align:center'>No students yet</td></tr>"
        recent_stu_html = f"""
        <div class="card" style="border:1.5px solid rgba(16,185,129,.3);
          background:linear-gradient(135deg,rgba(16,185,129,.06),rgba(79,70,229,.06))">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px">
            <h3 style="margin:0;color:#1f7a4d">&#128336; Latest Student Registrations
              <span id="rstu-label" style="font-size:12px;font-weight:400;color:var(--muted);margin-left:6px">
                — showing {min(2,len(ctx.get("recent_stus",[]))) or 0} of {len(ctx.get("recent_stus",[]))}
              </span>
            </h3>
            <span style="font-size:12px;color:var(--muted)">{total_stu} total</span>
          </div>
          <div style="overflow-x:auto">
          <table style="font-size:13px"><thead><tr>
            <th>#</th><th>Student ID</th><th>Seat No</th><th>Full Name</th><th>Course</th><th>Sem</th>
          </tr></thead>
          <tbody id="rstu-tbody">
{"".join(
            ("<tr class='rstu-row' style='background:rgba(16,185,129,.04);display:"
            +("" if i<2 else "none")+"'>"
            +f"<td style='color:var(--muted);font-size:11px'>{i+1}</td>"
            +f"<td><span class='chip'>{h(r['student_id'])}</span></td>"
            +f"<td>{h(r['seat_no'])}</td>"
            +f"<td><strong>{h(r['full_name'])}</strong></td>"
            +f"<td style='max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'>{h(r['course'])}</td>"
            +f"<td>{r['semester']}</td></tr>")
            for i,r in enumerate(ctx.get("recent_stus",[]))
          ) or "<tr><td colspan='6' style='color:var(--muted);padding:20px;text-align:center'>No students registered yet.</td></tr>"}
          </tbody></table></div>
          <div id="rstu-btn-row" style="display:flex;gap:8px;margin-top:12px">
            {('<button class="btn ghost sm" id="rstu-show-btn" onclick="rstuShowMore()" '
              'style="flex:1;justify-content:center">&#9660; Show More</button>'
              '<button class="btn ghost sm" id="rstu-close-btn" onclick="rstuShowLess()" '
              'style="flex:1;justify-content:center;display:none">&#9650; Show Less</button>')
            if len(ctx.get("recent_stus",[])) > 2 else ""}
          </div>
        </div>
        <script>
        function rstuShowMore(){{
          document.querySelectorAll('.rstu-row').forEach(function(r){{r.style.display='';}});
          document.getElementById('rstu-show-btn').style.display='none';
          document.getElementById('rstu-close-btn').style.display='';
          document.getElementById('rstu-label').textContent=' — showing all {len(ctx.get("recent_stus",[]))}';
        }}
        function rstuShowLess(){{
          document.querySelectorAll('.rstu-row').forEach(function(r,i){{r.style.display=i<2?'':'none';}});
          document.getElementById('rstu-show-btn').style.display='';
          document.getElementById('rstu-close-btn').style.display='none';
          document.getElementById('rstu-label').textContent=' — showing {min(2,len(ctx.get("recent_stus",[]))) or 0} of {len(ctx.get("recent_stus",[]))}';
        }}
        </script>
"""
        course_counts = {}
        for s in ctx["students"]:
            course_counts[s["course"]] = course_counts.get(s["course"],0)+1
        course_summary_html = " &nbsp;|&nbsp; ".join(
            f"<span class='chip'>{h(c)}: {n}</span>" for c,n in course_counts.items())


        course_opts = "".join(
            f"<option value='{h(c)}'>{h(c)}</option>"
            for c in ctx.get("all_courses", [])
        )
        if not course_opts:
            course_opts = "<option value=''>No courses yet — add subjects first</option>"

        body = f"""
        <div class="topbar"><h2>Students</h2>
          <span style="color:var(--muted);font-size:13px">{total_stu} student(s) registered</span>
        </div>
        {flash_html}
        <style>
          .diag-box{{background:rgba(245,158,11,.10);border:1px solid rgba(245,158,11,.35);
            border-radius:12px;padding:16px 20px;margin-bottom:18px}}
          .diag-title{{font-weight:700;color:#b8912f;margin-bottom:8px;font-size:13px}}
          .diag-pre{{margin:0;white-space:pre-wrap;word-break:break-word;
            font-family:'Consolas','Courier New',monospace;font-size:12px;
            color:var(--text);line-height:1.7}}
          .modal-backdrop{{display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);
            backdrop-filter:blur(4px);z-index:1000;align-items:center;justify-content:center}}
          .modal-backdrop.open{{display:flex}}
          .modal-box{{background:var(--card);border:1px solid var(--border);border-radius:18px;
            padding:28px;width:min(560px,94vw);box-shadow:0 24px 64px rgba(0,0,0,.5);
            max-height:90vh;overflow-y:auto}}
          .modal-box h3{{margin:0 0 18px;color:var(--cyan-2);font-size:16px}}
          .modal-btns{{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}}
          .dup-warn{{color:#b8912f;font-size:12px;margin-top:3px;display:none}}
        </style>

        <div class="grid-2">
          <div class="card"><h3>Register Single Student</h3>
            <form method="post" id="reg-stu-form">
              <div class="form-row" style="grid-template-columns:1fr 1fr">
                <div class="field">
                  <label>Student ID</label>
                  <input name="student_id" id="reg-sid" required
                    oninput="checkDup('reg-sid','warn-sid','{url_for('admin_check_dup')}','student_id')">
                  <div id="warn-sid" class="dup-warn">⚠️ This Student ID is already taken</div>
                </div>
                <div class="field">
                  <label>Seat Number</label>
                  <input name="seat_no" id="reg-seat" required
                    oninput="checkDup('reg-seat','warn-seat','{url_for('admin_check_dup')}','seat_no')">
                  <div id="warn-seat" class="dup-warn">⚠️ This Seat Number is already assigned</div>
                </div>
              </div>
              <div class="field"><label>Full Candidate Name</label>
                <input name="full_name" required></div>
              <div class="field"><label>Mother's Name</label>
                <input name="mother_name" required></div>
              <div class="field"><label>Course / Program</label>
                <select name="course" id="reg-course" required
                  onchange="loadSemesters(this.value)">
                  <option value="">— Select Course —</option>
                  {course_opts}
                </select>
              </div>
              <div class="form-row" style="grid-template-columns:1fr 1fr">
                <div class="field"><label>Semester</label>
                  <select name="semester" id="reg-sem" required>
                    <option value="">— Semester —</option>
                    <option value="1">Semester 1</option>
                    <option value="2">Semester 2</option>
                    <option value="3">Semester 3</option>
                    <option value="4">Semester 4</option>
                    <option value="5">Semester 5</option>
                    <option value="6">Semester 6</option>
                    <option value="7">Semester 7</option>
                    <option value="8">Semester 8</option>
                    <option value="9">Semester 9</option>
                    <option value="10">Semester 10</option>
                    <option value="11">Semester 11</option>
                    <option value="12">Semester 12</option>
                  </select>
                </div>
                <div class="field"><label>Academic Year</label>
                  <select name="academic_year">
                    <option value="2024-25">2024-25</option>
                    <option value="2025-26" selected>2025-26</option>
                    <option value="2026-27">2026-27</option>
                    <option value="2027-28">2027-28</option>
                  </select>
                </div>
              </div>
              <div class="field"><label>Email (optional)</label>
                <input name="email" type="email"></div>
              <div class="field"><label>Initial Password</label>
                <input name="password" value="student123" required></div>
              <div style="display:flex;gap:8px">
                <button class="btn" type="submit" style="flex:1;justify-content:center">
                  Register Student
                </button>
                <button class="btn ghost" type="reset"
                  style="padding:10px 18px;white-space:nowrap"
                  onclick="document.getElementById('warn-sid').style.display='none';
                           document.getElementById('warn-seat').style.display='none';"
                  title="Clear all fields">&#10006; Reset</button>
              </div>
            </form>
            <script>
            var _dupTimer={{}};
            function checkDup(inputId, warnId, url, field){{
              clearTimeout(_dupTimer[inputId]);
              var val=document.getElementById(inputId).value.trim();
              var warn=document.getElementById(warnId);
              if(!val){{warn.style.display='none';return;}}
              _dupTimer[inputId]=setTimeout(function(){{
                fetch(url+'?field='+field+'&value='+encodeURIComponent(val))
                  .then(function(r){{return r.json();}})
                  .then(function(d){{warn.style.display=d.exists?'block':'none';}})
                  .catch(function(){{}});
              }},400);
            }}
            function loadSemesters(course){{
              // Semesters are already hardcoded 1-6; just keep select open
            }}
            </script>
          </div>
          <div class="card">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px">
              <h3 style="margin:0">Bulk Upload Students</h3>
              <a href="{url_for('admin_students_sample_csv')}" class="btn ghost sm">⬇ Template</a>
            </div>
            <p style="color:var(--muted);font-size:13px;margin-bottom:10px">
              Required: <code style="font-size:11.5px">student_id, seat_no, full_name, mother_name, course, semester</code><br>
              Optional: <code style="font-size:11.5px">email, password</code> &nbsp;
              <span class="chip">.csv</span> <span class="chip">.xlsx</span>
            </p>
            <div style="background:rgba(16,185,129,.08);border:1px solid rgba(16,185,129,.2);
              border-radius:10px;padding:10px 12px;margin-bottom:14px;font-size:12.5px;color:var(--muted)">
              💡 Default password: <strong style="color:var(--text)">student123</strong>
            </div>
            <form method="post" action="{url_for('admin_students_bulk')}" enctype="multipart/form-data">
              <div class="field"><label>Choose File</label>
                <input type="file" name="file" accept=".csv,.xlsx,.txt" required></div>
              <button class="btn" type="submit" style="width:100%;justify-content:center">Upload &amp; Import</button>
            </form>
          </div>
        </div>

        <!-- ── Latest Student Registrations (before All Students) ── -->
        {recent_stu_html}

        <div class="card">
          <div style="display:flex;align-items:center;justify-content:space-between;
            margin-bottom:14px;flex-wrap:wrap;gap:8px">
            <div>
              <h3 style="margin:0 0 4px">All Students ({total_stu})</h3>
              <div style="font-size:12.5px">{course_summary_html}</div>
            </div>
            <input id="stu-search" type="search"
              placeholder="&#128269; Search by ID, name, seat no or course..."
              oninput="filterTable('stu-search','stu-tbody');stuClearSelection()"
              style="padding:9px 14px;border:1.5px solid var(--border);border-radius:10px;
                background:var(--surface);color:var(--text);font-size:15px;outline:none;width:380px">
          </div>

          <div id="stu-bulk-bar" style="display:none;align-items:center;gap:12px;
            background:var(--bad-bg);border:1px solid rgba(179,38,30,.28);
            border-radius:10px;padding:10px 14px;margin-bottom:12px">
            <span style="font-size:13.5px;font-weight:600;color:var(--bad)">
              <strong id="stu-bulk-count">0</strong> selected
            </span>
            <button class="btn danger sm" type="button"
              onclick="stuBulkDelete()">🗑 Delete Selected</button>
            <button class="btn ghost sm" type="button"
              onclick="stuClearSelection()" style="margin-left:auto">✕ Clear</button>
          </div>

          <form id="stu-bulk-form" method="post" action="{url_for('admin_students_bulk_delete')}">
          <div style="overflow-x:auto">
          <table><thead><tr>
            <th style="width:32px"><input type="checkbox" id="stu-select-all"
              onclick="stuToggleAll(this)" title="Select all visible"></th>
            <th>Student ID</th><th>Seat No</th><th>Name</th>
            <th>Mother's Name</th><th>Course</th><th>Sem</th><th>Email</th><th>Actions</th></tr></thead>
          <tbody id="stu-tbody">{st_rows}</tbody></table></div>
          </form>
        </div>

        <!-- Edit Student Modal -->
        <div id="stu-modal" class="modal-backdrop" onclick="if(event.target===this)closeStuEdit()">
          <div class="modal-box">
            <h3>✏️ Edit Student</h3>
            <form id="stu-edit-form" method="post">
              <div class="form-row" style="grid-template-columns:1fr 1fr">
                <div class="field"><label>Student ID</label>
                  <input id="ss-id" name="student_id" required></div>
                <div class="field"><label>Seat Number</label>
                  <input id="ss-seat" name="seat_no" required></div>
              </div>
              <div class="field"><label>Full Name</label>
                <input id="ss-name" name="full_name" required></div>
              <div class="field"><label>Mother's Name</label>
                <input id="ss-mom" name="mother_name" required></div>
              <div class="form-row" style="grid-template-columns:2fr 1fr">
                <div class="field"><label>Course</label>
                  <input id="ss-course" name="course" required></div>
                <div class="field"><label>Semester</label>
                  <input id="ss-sem" name="semester" type="number" min="1" required></div>
              </div>
              <div class="field"><label>Email</label>
                <input id="ss-email" name="email" type="email"></div>
              <div class="field">
                <label>New Password <span style="color:var(--muted);font-weight:400">(leave blank to keep current)</span></label>
                <input id="ss-pwd" name="password" type="password" minlength="6" placeholder="Leave blank to keep unchanged">
              </div>
              <div class="modal-btns">
                <button type="button" class="btn ghost sm" onclick="closeStuEdit()">Cancel</button>
                <button class="btn sm" type="submit">Save Changes</button>
              </div>
            </form>
          </div>
        </div>

        <script>
        function filterTable(inputId,tbodyId){{
          var q=document.getElementById(inputId).value.toLowerCase();
          document.getElementById(tbodyId).querySelectorAll('tr[data-search]').forEach(function(r){{
            r.style.display=r.dataset.search.includes(q)?'':'none';
          }});
        }}

        /* ── Bulk delete ── */
        function stuUpdateBulkBar(){{
          var n=document.querySelectorAll('.stu-row-cb:checked').length;
          document.getElementById('stu-bulk-count').textContent=n;
          document.getElementById('stu-bulk-bar').style.display=n>0?'flex':'none';
          var visible=Array.prototype.slice.call(document.querySelectorAll('#stu-tbody tr'))
            .filter(function(r){{return r.style.display!=='none';}});
          var checkedVisible=visible.filter(function(r){{
            var cb=r.querySelector('.stu-row-cb'); return cb&&cb.checked;
          }});
          document.getElementById('stu-select-all').checked=
            visible.length>0 && checkedVisible.length===visible.length;
        }}
        function stuToggleAll(master){{
          document.querySelectorAll('#stu-tbody tr').forEach(function(r){{
            if(r.style.display==='none') return;  // respect the current search filter
            var cb=r.querySelector('.stu-row-cb');
            if(cb) cb.checked=master.checked;
          }});
          stuUpdateBulkBar();
        }}
        function stuClearSelection(){{
          document.querySelectorAll('.stu-row-cb').forEach(function(cb){{cb.checked=false;}});
          document.getElementById('stu-select-all').checked=false;
          stuUpdateBulkBar();
        }}
        function stuBulkDelete(){{
          var n=document.querySelectorAll('.stu-row-cb:checked').length;
          if(n===0) return;
          if(!confirm('Delete '+n+' selected student(s)? Their marks will be deleted too. This cannot be undone.')) return;
          document.getElementById('stu-bulk-form').submit();
        }}
        function stuDeleteOne(id,name){{
          if(!confirm('Delete '+name+'? This cannot be undone.')) return;
          fetch('{url_for("admin_student_delete",sid=0)}'.replace('/0','/'+id), {{method:'POST'}})
            .then(function(r){{ if(r.ok) location.reload(); else alert('Delete failed — please try again.'); }})
            .catch(function(){{ alert('Delete failed — please try again.'); }});
        }}

        function openStuEdit(id,sid,seat,name,mom,course,sem,email){{
          document.getElementById('stu-edit-form').action=
            '{url_for("admin_student_update",sid=0)}'.replace('/0','/'+id);
          document.getElementById('ss-id').value=sid;
          document.getElementById('ss-seat').value=seat;
          document.getElementById('ss-name').value=name;
          document.getElementById('ss-mom').value=mom;
          document.getElementById('ss-course').value=course;
          document.getElementById('ss-sem').value=sem;
          document.getElementById('ss-email').value=email;
          document.getElementById('ss-pwd').value='';
          document.getElementById('stu-modal').classList.add('open');
        }}
        function closeStuEdit(){{document.getElementById('stu-modal').classList.remove('open')}}
        </script>

"""
    # ── Marks ─────────────────────────────────────────────────────────────
    elif view == "marks":
        fl_text = ctx.get("flash_text","")
        fl_type = ctx.get("flash_type","ok")
        msg     = ctx.get("message","")

        def _fhtml(text, ftype):
            if not text: return ""
            if ftype == "ok":   return f'<div class="success">{h(text)}</div>'
            if ftype == "error": return f'<div class="error">{h(text)}</div>'
            safe = text.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            return f'<div class="diag-box"><div class="diag-title">📋 Import Diagnosis</div><pre class="diag-pre">{safe}</pre></div>'

        flash_html = _fhtml(fl_text, fl_type)
        msg_html   = _fhtml(ctx.get("message",""), ctx.get("message_type","ok"))

        stu_opts="".join(
            f"<option value='{s['id']}'>{h(s['student_id'])} — {h(s['full_name'])} ({h(s['course'])} S{s['semester']})</option>"
            for s in ctx["students"])
        sub_opts="".join(
            f"<option value='{s['id']}'>{h(s['sub_code'])} — {h(s['sub_name'])} ({h(s['course'])} S{s['semester']})</option>"
            for s in ctx["subjects"])

        def _s(v): return str(v or "").lower()   # safe str+lower for any SQLite type
        _recent_list = list(ctx["recent"])
        total_recent = len(_recent_list)
        rec_rows = "".join(
            "<tr class='mrec-row' data-search='"
            +h(_s(f"{r['student_id']} {r['full_name']} {r['sub_code']} {r['sub_name']}"))
            +"' style='"+("" if i < 2 else "display:none")+"'>"
            +"<td><input type='checkbox' class='mk-row-cb' value='"+str(r['id'])+"' onclick='mkUpdateBulkBar()'></td>"
            +"<td><span class='chip'>"+_s(r['student_id'])+"</span></td>"
            +"<td>"+h(r['full_name'])+"</td>"
            +"<td><span class='chip good'>"+h(r['sub_code'])+"</span></td>"
            +"<td>"+h(r['sub_name'])+"</td>"
            +"<td id='int-"+str(r['id'])+"'>"+str(r['internal_marks'])+"</td>"
            +"<td id='uex-"+str(r['id'])+"'>"+str(r['university_marks'])+"</td>"
            +"<td><strong>"+str((r['internal_marks'] or 0)+(r['university_marks'] or 0))+"</strong></td>"
            +"<td style='white-space:nowrap;display:flex;gap:6px'>"
            +"<button class='btn sm' type='button' onclick='openMarkEdit("+str(r['id'])+","+str(r['internal_marks'] or 0)+","+str(r['university_marks'] or 0)+")'>✏️ Edit</button>"
            +"<form method='post' action='"+url_for('admin_mark_delete',mid=r['id'])
            +"' onsubmit=\"return confirm('Delete this mark record?')\" style='margin:0'>"
            +"<button class='btn danger sm'>🗑</button></form>"
            +"</td></tr>"
            for i, r in enumerate(_recent_list)
        ) or "<tr><td colspan='9' style='color:var(--muted);text-align:center;padding:24px'>No marks entered yet — use Manual Entry or Bulk Upload above to add marks.</td></tr>"

        all_sids   = [s["student_id"] for s in ctx["students"]]
        all_codes  = [s["sub_code"]   for s in ctx["subjects"]]
        # Show first 6 initially, rest hidden — JS toggles them
        def _disp(i): return "" if i < 6 else "none"
        sid_chips_all  = "".join(
            f"<span class='chip msid-chip' style='display:{_disp(i)}'>{h(sid)}</span> "
            for i,sid in enumerate(all_sids))
        code_chips_all = "".join(
            f"<span class='chip good mcode-chip' style='display:{_disp(i)}'>{h(c)}</span> "
            for i,c in enumerate(all_codes))
        sid_note   = f"+ {len(all_sids)-6} more"  if len(all_sids)>6  else ""
        code_note  = f"+ {len(all_codes)-6} more" if len(all_codes)>6 else ""
        # Recent students (last 5) and recent subjects (last 5) for quick ref
        recent_stus_ref = ctx.get("recent_stus",[])[:5]
        recent_subs_ref = ctx.get("recent_subs",[])[:5]

        body = f"""
        <div class="topbar"><h2>Marks Entry</h2></div>
        {flash_html}
        {msg_html}

        <style>
          .diag-box{{background:rgba(245,158,11,.10);border:1px solid rgba(245,158,11,.35);
            border-radius:12px;padding:16px 20px;margin-bottom:18px}}
          .diag-title{{font-weight:700;color:#b8912f;margin-bottom:10px;font-size:14px}}
          .diag-pre{{margin:0;white-space:pre-wrap;word-break:break-word;
            font-family:'Consolas','Courier New',monospace;font-size:12.5px;
            color:var(--text);line-height:1.7}}
          .ref-chips{{display:flex;flex-wrap:wrap;gap:4px;margin-top:6px}}
          .modal-backdrop{{display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);
            backdrop-filter:blur(4px);z-index:1000;align-items:center;justify-content:center}}
          .modal-backdrop.open{{display:flex}}
          .modal-box{{background:var(--card);border:1px solid var(--border);border-radius:18px;
            padding:28px;width:min(420px,92vw);box-shadow:0 24px 64px rgba(0,0,0,.5)}}
          .modal-box h3{{margin:0 0 18px;color:var(--cyan-2);font-size:16px}}
          .modal-btns{{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}}
        </style>



        <div class="card"><h3>&#9998; Manual Entry</h3>
          <form method="post" id="marks-entry-form">
            <!-- Row 1: Subject first → Student filtered by subject course -->
            <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px;margin-bottom:14px">
              <div class="field" style="margin:0">
                <label>1. Subject</label>
                <select id="me-subject" name="subject_id" required
                  onchange="filterStudentsBySubject(this.value)">
                  <option value="">— Select Subject —</option>
                  {sub_opts}
                </select>
              </div>
              <div class="field" style="margin:0">
                <label>2. Student
                  <span id="me-stu-badge" style="color:var(--muted);font-size:11px;font-weight:400;margin-left:4px"></span>
                </label>
                <select id="me-student" name="student_pk" required>
                  <option value="">— Select subject first —</option>
                </select>
              </div>
              <div class="field" style="margin:0"><label>Academic Year</label>
                <select name="academic_year">
                  <option value="2024-25">2024-25</option>
                  <option value="2025-26" selected>2025-26</option>
                  <option value="2026-27">2026-27</option>
                  <option value="2027-28">2027-28</option>
                </select>
              </div>
            </div>
            <!-- Row 2: Marks + Save + Reset on same line -->
            <div style="display:grid;grid-template-columns:1fr 1fr auto auto;gap:14px;align-items:end">
              <div class="field" style="margin:0"><label>Internal Marks (max 40)</label>
                <input name="internal_marks" type="number" step="0.5" min="0" max="40" value="0" required></div>
              <div class="field" style="margin:0"><label>University Marks (max 60)</label>
                <input name="university_marks" type="number" step="0.5" min="0" max="60" value="0" required></div>
              <button class="btn" type="submit" style="white-space:nowrap;height:42px">&#10003; Save Marks</button>
              <button class="btn ghost" type="reset" id="me-reset-btn" style="white-space:nowrap;height:42px"
                onclick="clearMarksForm()" title="Clear all fields">&#10006; Reset</button>
            </div>
          </form>

          <script>
          /* subjects and students data for filtering */
          var _meSubs=__SUBJECTS_JSON__;
          var _meStu=__STUDENTS_JSON__;

          function filterStudentsBySubject(subId){{
            var sel=document.getElementById('me-student');
            var badge=document.getElementById('me-stu-badge');
            sel.innerHTML='<option value="">— Select student —</option>';
            if(!subId){{badge.textContent=''; return;}}

            /* Find the selected subject to get its course */
            var sub=_meSubs.find(function(s){{return s.id==subId;}});
            if(!sub){{badge.textContent=''; return;}}

            /* Filter students by same course (and same semester if set) */
            var matched=_meStu.filter(function(s){{
              return s.course===sub.course && s.semester===sub.semester;
            }});
            /* Fallback: if no same-semester match, show all students of that course */
            if(matched.length===0){{
              matched=_meStu.filter(function(s){{return s.course===sub.course;}});
            }}
            /* Final fallback: show all students */
            if(matched.length===0) matched=_meStu;

            matched.forEach(function(s){{
              var o=document.createElement('option');
              o.value=s.id;
              /* Show only ID and Name — clean and readable */
              o.textContent=s.student_id+' — '+s.full_name;
              sel.appendChild(o);
            }});
            badge.textContent='('+matched.length+' student'+(matched.length===1?'':'s')+')';
          }}

          function clearMarksForm(){{
            document.getElementById('me-subject').value='';
            document.getElementById('me-student').innerHTML=
              '<option value="">— Select subject first —</option>';
            document.getElementById('me-stu-badge').textContent='';
          }}
          </script>
        </div>

        <div class="card">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:8px">
            <h3 style="margin:0">Bulk Upload</h3>
            <a href="{url_for('admin_marks_sample_csv')}" class="btn ghost sm">⬇ Download Sample CSV</a>
          </div>
          <p style="color:var(--muted);font-size:13px;margin-bottom:10px">
            Columns: <code style="font-size:12px">student_id, sub_code, internal_marks, university_marks</code>
          </p>
          <!-- ── Student IDs ── -->
          <div style="background:rgba(99,102,241,.08);border:1px solid var(--border);
            border-radius:10px;padding:12px;margin-bottom:10px">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
              <div style="font-size:11px;color:var(--muted);font-weight:700;
                text-transform:uppercase;letter-spacing:.07em">
                ✅ Registered Student IDs ({len(all_sids)} total)
              </div>
              {('<div style="display:flex;gap:6px">'
                '<button class="btn ghost sm" id="sid-more-btn" onclick="sidShowMore()" '
                'style="font-size:11px;padding:3px 10px">&#9660; Show More</button>'
                '<button class="btn ghost sm" id="sid-less-btn" onclick="sidShowLess()" '
                'style="font-size:11px;padding:3px 10px;display:none">&#9650; Show Less</button>'
                '</div>') if len(all_sids)>6 else ""}
            </div>
            <div class="ref-chips" id="sid-chips-box">
              {sid_chips_all or '<span style="color:var(--muted);font-size:12px">No students yet</span>'}
            </div>
            {('<div style="color:var(--muted);font-size:11.5px;margin-top:6px" id="sid-note">'+sid_note+'</div>') if sid_note else ""}
          </div>
          <!-- ── Subject Codes ── -->
          <div style="background:rgba(16,185,129,.08);border:1px solid var(--border);
            border-radius:10px;padding:12px;margin-bottom:10px">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
              <div style="font-size:11px;color:var(--muted);font-weight:700;
                text-transform:uppercase;letter-spacing:.07em">
                ✅ Registered Subject Codes ({len(all_codes)} total)
              </div>
              {('<div style="display:flex;gap:6px">'
                '<button class="btn ghost sm" id="code-more-btn" onclick="codeShowMore()" '
                'style="font-size:11px;padding:3px 10px">&#9660; Show More</button>'
                '<button class="btn ghost sm" id="code-less-btn" onclick="codeShowLess()" '
                'style="font-size:11px;padding:3px 10px;display:none">&#9650; Show Less</button>'
                '</div>') if len(all_codes)>6 else ""}
            </div>
            <div class="ref-chips" id="code-chips-box">
              {code_chips_all or '<span style="color:var(--muted);font-size:12px">No subjects yet</span>'}
            </div>
            {('<div style="color:var(--muted);font-size:11.5px;margin-top:6px" id="code-note">'+code_note+'</div>') if code_note else ""}
          </div>
          <!-- ── Recently Added Students ── -->
          <div style="background:rgba(16,185,129,.06);border:1px solid rgba(16,185,129,.2);
            border-radius:10px;padding:12px;margin-bottom:10px">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
              <div style="font-size:11px;color:#1f7a4d;font-weight:700;
                text-transform:uppercase;letter-spacing:.06em">
                &#128100; Recently Added Students ({len(recent_stus_ref)} shown)
              </div>
              {('<div style="display:flex;gap:6px">'
                '<button class="btn ghost sm" id="qstu-show-btn" onclick="qstuShowMore()" style="font-size:11px;padding:3px 10px">&#9660; Show More</button>'
                '<button class="btn ghost sm" id="qstu-close-btn" onclick="qstuShowLess()" style="font-size:11px;padding:3px 10px;display:none">&#9650; Show Less</button>'
                '</div>') if len(recent_stus_ref) > 2 else ""}
            </div>
            <div id="qstu-box">
            {"".join(
              "<div class='qstu-item' style='font-size:12px;padding:3px 0;"
              "border-bottom:1px solid rgba(255,255,255,.05);"
              +"display:"+("" if i<2 else "none")+"'>"
              +f"<span style='color:var(--cyan-2);font-family:monospace;margin-right:6px'>{h(r['student_id'])}</span>"
              +f"<strong style='color:var(--text)'>{h(r['full_name'])}</strong>"
              +f" <span style='color:var(--muted);font-size:11px'>({h(r['course'])} S{r['semester']})</span></div>"
              for i,r in enumerate(recent_stus_ref)
            ) or "<div style='color:var(--muted);font-size:12px'>No students yet</div>"}
            </div>
          </div>
          <!-- ── Recently Added Subjects ── -->
          <div style="background:rgba(6,182,212,.06);border:1px solid rgba(6,182,212,.2);
            border-radius:10px;padding:12px;margin-bottom:14px">
            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
              <div style="font-size:11px;color:var(--cyan-2);font-weight:700;
                text-transform:uppercase;letter-spacing:.06em">
                &#128218; Recently Added Subjects ({len(recent_subs_ref)} shown)
              </div>
              {('<div style="display:flex;gap:6px">'
                '<button class="btn ghost sm" id="qsub-show-btn" onclick="qsubShowMore()" style="font-size:11px;padding:3px 10px">&#9660; Show More</button>'
                '<button class="btn ghost sm" id="qsub-close-btn" onclick="qsubShowLess()" style="font-size:11px;padding:3px 10px;display:none">&#9650; Show Less</button>'
                '</div>') if len(recent_subs_ref) > 2 else ""}
            </div>
            <div id="qsub-box">
            {"".join(
              "<div class='qsub-item' style='font-size:12px;padding:3px 0;"
              "border-bottom:1px solid rgba(255,255,255,.05);"
              +"display:"+("" if i<2 else "none")+"'>"
              +f"<span style='color:var(--cyan-2);font-family:monospace;margin-right:6px'>{h(r['sub_code'])}</span>"
              +f"<strong style='color:var(--text)'>{h(r['sub_name'])}</strong>"
              +f" <span style='color:var(--muted);font-size:11px'>({h(r['course'])} S{r['semester']})</span></div>"
              for i,r in enumerate(recent_subs_ref)
            ) or "<div style='color:var(--muted);font-size:12px'>No subjects yet</div>"}
            </div>
          </div>
          <script>
          function qstuShowMore(){{
            document.querySelectorAll('.qstu-item').forEach(function(el){{el.style.display='';}});
            document.getElementById('qstu-show-btn').style.display='none';
            document.getElementById('qstu-close-btn').style.display='';
          }}
          function qstuShowLess(){{
            document.querySelectorAll('.qstu-item').forEach(function(el,i){{el.style.display=i<2?'':'none';}});
            document.getElementById('qstu-show-btn').style.display='';
            document.getElementById('qstu-close-btn').style.display='none';
          }}
          function qsubShowMore(){{
            document.querySelectorAll('.qsub-item').forEach(function(el){{el.style.display='';}});
            document.getElementById('qsub-show-btn').style.display='none';
            document.getElementById('qsub-close-btn').style.display='';
          }}
          function qsubShowLess(){{
            document.querySelectorAll('.qsub-item').forEach(function(el,i){{el.style.display=i<2?'':'none';}});
            document.getElementById('qsub-show-btn').style.display='';
            document.getElementById('qsub-close-btn').style.display='none';
          }}
          </script>
          <script>
          function sidShowMore(){{
            document.querySelectorAll('.msid-chip').forEach(function(c){{c.style.display='';}});
            document.getElementById('sid-more-btn').style.display='none';
            document.getElementById('sid-less-btn').style.display='';
            var n=document.getElementById('sid-note'); if(n) n.style.display='none';
          }}
          function sidShowLess(){{
            document.querySelectorAll('.msid-chip').forEach(function(c,i){{c.style.display=i<6?'':'none';}});
            document.getElementById('sid-more-btn').style.display='';
            document.getElementById('sid-less-btn').style.display='none';
            var n=document.getElementById('sid-note'); if(n) n.style.display='';
          }}
          function codeShowMore(){{
            document.querySelectorAll('.mcode-chip').forEach(function(c){{c.style.display='';}});
            document.getElementById('code-more-btn').style.display='none';
            document.getElementById('code-less-btn').style.display='';
            var n=document.getElementById('code-note'); if(n) n.style.display='none';
          }}
          function codeShowLess(){{
            document.querySelectorAll('.mcode-chip').forEach(function(c,i){{c.style.display=i<6?'':'none';}});
            document.getElementById('code-more-btn').style.display='';
            document.getElementById('code-less-btn').style.display='none';
            var n=document.getElementById('code-note'); if(n) n.style.display='';
          }}
          </script>
          <form method="post" action="{url_for('admin_marks_bulk')}" enctype="multipart/form-data">
            <div class="form-row">
              <div class="field"><label>File (.csv / .xlsx / .txt)</label>
                <input type="file" name="file" accept=".csv,.xlsx,.txt" required></div>
              <div class="field" style="align-self:end">
                <button class="btn" type="submit">Upload &amp; Import</button></div>
            </div>
          </form>
        </div>

        <div class="card" style="border:1.5px solid rgba(6,182,212,.3);
          background:linear-gradient(135deg,rgba(6,182,212,.06),rgba(79,70,229,.06))">
          <div style="display:flex;align-items:center;justify-content:space-between;
            margin-bottom:14px;flex-wrap:wrap;gap:10px">
            <h3 style="margin:0;color:var(--cyan-2)">&#128336; Recent Mark Entries
              <span id="mrec-label" style="font-size:12px;font-weight:400;color:var(--muted);margin-left:6px">
                — showing {min(2,total_recent)} of {total_recent}
              </span>
            </h3>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end">
              {('<button class="btn ghost sm" id="mrec-show-btn" onclick="mrecShowMore()" style="white-space:nowrap">&#9660; Show More</button>'
                '<button class="btn ghost sm" id="mrec-close-btn" onclick="mrecShowLess()" style="white-space:nowrap;display:none">&#9650; Show Less</button>')
               if total_recent > 2 else ""}
              <input id="marks-common-search" type="search"
                placeholder="&#128269; Search student ID, name, subject..."
                oninput="mrecFilter(this.value)"
                style="width:260px;padding:8px 12px;
                  border:1.5px solid var(--border);border-radius:10px;
                  background:var(--surface);color:var(--text);font-size:13px;outline:none">
              <button class="btn ghost sm" type="button"
                onclick="document.getElementById('marks-common-search').value='';mrecFilter('')"
                style="white-space:nowrap">&#10006; Clear</button>
            </div>
          </div>
          <div id="mk-bulk-bar" style="display:none;align-items:center;gap:12px;
            background:var(--bad-bg);border:1px solid rgba(179,38,30,.28);
            border-radius:10px;padding:10px 14px;margin-bottom:12px">
            <span style="font-size:13.5px;font-weight:600;color:var(--bad)">
              <strong id="mk-bulk-count">0</strong> selected
            </span>
            <button class="btn danger sm" type="button"
              onclick="mkBulkDelete()">🗑 Delete Selected</button>
            <button class="btn ghost sm" type="button"
              onclick="mkClearSelection()" style="margin-left:auto">✕ Clear</button>
          </div>
          <form id="mk-bulk-form" method="post" action="{url_for('admin_marks_bulk_delete')}"
            style="display:none"></form>
          <div style="overflow-x:auto">
          <table style="font-size:13px"><thead><tr>
            <th style="width:32px"><input type="checkbox" id="mk-select-all"
              onclick="mkToggleAll(this)" title="Select all visible"></th>
            <th>Student ID</th><th>Name</th><th>Code</th>
            <th>Subject</th><th>INT</th><th>UEX</th><th>Total</th><th>Actions</th>
          </tr></thead>
          <tbody id="marks-tbody">{rec_rows}</tbody></table></div>

          <div style="margin-top:18px;padding-top:14px;border-top:1px dashed var(--border)">
            <h4 style="margin:0 0 4px;font-size:14px">🧹 Bulk Delete by Subject / Student</h4>
            <p style="margin:0 0 10px;font-size:12.5px;color:var(--muted)">
              Removes <strong>every</strong> mark record for the chosen subject and/or student
              &mdash; not only the rows listed above.</p>
            <form method="post" action="{url_for('admin_marks_bulk_delete')}"
              onsubmit="return mkFilterConfirm(this)">
              <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
                <select name="filter_subject_id" style="min-width:240px;padding:8px 12px;
                  border:1.5px solid var(--border);border-radius:10px;background:var(--surface);
                  color:var(--text);font-size:13px">
                  <option value="">— Any subject —</option>{sub_opts}</select>
                <select name="filter_student_id" style="min-width:240px;padding:8px 12px;
                  border:1.5px solid var(--border);border-radius:10px;background:var(--surface);
                  color:var(--text);font-size:13px">
                  <option value="">— Any student —</option>{stu_opts}</select>
                <button class="btn danger sm" type="submit">🗑 Delete matching marks</button>
              </div>
            </form>
          </div>
          <script>
          var _mrecExpanded=false;
          function mrecShowMore(){{
            _mrecExpanded=true;
            document.querySelectorAll('.mrec-row').forEach(function(r){{r.style.display='';}});
            var sb=document.getElementById('mrec-show-btn');
            var cb=document.getElementById('mrec-close-btn');
            if(sb) sb.style.display='none';
            if(cb) cb.style.display='';
            document.getElementById('mrec-label').textContent=' — showing all {total_recent}';
            mkUpdateBulkBar();
          }}
          function mrecShowLess(){{
            _mrecExpanded=false;
            document.querySelectorAll('.mrec-row').forEach(function(r,i){{r.style.display=i<2?'':'none';}});
            var sb=document.getElementById('mrec-show-btn');
            var cb=document.getElementById('mrec-close-btn');
            if(sb) sb.style.display='';
            if(cb) cb.style.display='none';
            document.getElementById('mrec-label').textContent=' — showing {min(2,total_recent)} of {total_recent}';
            mkUpdateBulkBar();
          }}
          function mrecFilter(q){{
            q=q.toLowerCase();
            var rows=document.getElementById('marks-tbody').querySelectorAll('tr[data-search]');
            var shown=0;
            rows.forEach(function(r){{
              var match=!q||r.dataset.search.includes(q);
              r.style.display=(match&&(_mrecExpanded||shown++<2))?'':'none';
            }});
            mkUpdateBulkBar();
          }}
          function filterTable(id,tbodyId){{
            mrecFilter(document.getElementById(id).value);
          }}

          /* ── Bulk delete (only rows currently visible) ── */
          function mkChecked(){{
            return Array.prototype.slice.call(document.querySelectorAll('.mk-row-cb:checked'))
              .filter(function(cb){{return cb.closest('tr').style.display!=='none';}});
          }}
          function mkUpdateBulkBar(){{
            var n=mkChecked().length;
            document.getElementById('mk-bulk-count').textContent=n;
            document.getElementById('mk-bulk-bar').style.display=n>0?'flex':'none';
            var visible=Array.prototype.slice.call(document.querySelectorAll('#marks-tbody tr[data-search]'))
              .filter(function(r){{return r.style.display!=='none';}});
            document.getElementById('mk-select-all').checked=
              visible.length>0 && visible.every(function(r){{return r.querySelector('.mk-row-cb').checked;}});
          }}
          function mkToggleAll(master){{
            document.querySelectorAll('#marks-tbody tr[data-search]').forEach(function(r){{
              if(r.style.display==='none') return;
              r.querySelector('.mk-row-cb').checked=master.checked;
            }});
            mkUpdateBulkBar();
          }}
          function mkClearSelection(){{
            document.querySelectorAll('.mk-row-cb').forEach(function(cb){{cb.checked=false;}});
            document.getElementById('mk-select-all').checked=false;
            mkUpdateBulkBar();
          }}
          function mkBulkDelete(){{
            var cbs=mkChecked();
            if(cbs.length===0) return;
            if(!confirm('Delete '+cbs.length+' selected mark record(s)? This cannot be undone.')) return;
            var f=document.getElementById('mk-bulk-form'); f.innerHTML='';
            cbs.forEach(function(cb){{
              var i=document.createElement('input'); i.type='hidden';
              i.name='mark_ids'; i.value=cb.value; f.appendChild(i);
            }});
            f.submit();
          }}
          function mkFilterConfirm(form){{
            var sub=form.filter_subject_id, stu=form.filter_student_id;
            if(!sub.value && !stu.value){{
              alert('Choose a subject and/or a student first.'); return false;
            }}
            var parts=[];
            if(sub.value) parts.push('subject "'+sub.options[sub.selectedIndex].text+'"');
            if(stu.value) parts.push('student "'+stu.options[stu.selectedIndex].text+'"');
            return confirm('Delete ALL mark records for '+parts.join(' and ')+'? This cannot be undone.');
          }}
          </script>
        </div>

        <!-- Edit Mark Modal -->
        <div id="mark-modal" class="modal-backdrop" onclick="if(event.target===this)closeMarkEdit()">
          <div class="modal-box">
            <h3>✏️ Edit Marks</h3>
            <form id="mark-edit-form" method="post">
              <div class="form-row" style="grid-template-columns:1fr 1fr">
                <div class="field"><label>Internal Marks (max 40)</label>
                  <input id="me-int" name="internal_marks" type="number" step="0.5" min="0" max="40" required></div>
                <div class="field"><label>University Exam Marks (max 60)</label>
                  <input id="me-uex" name="university_marks" type="number" step="0.5" min="0" max="60" required></div>
              </div>
              <div class="modal-btns">
                <button type="button" class="btn ghost sm" onclick="closeMarkEdit()">Cancel</button>
                <button class="btn sm" type="submit">Update Marks</button>
              </div>
            </form>
          </div>
        </div>

        <script>
        function filterTable(inputId,tbodyId){{
          var q=document.getElementById(inputId).value.toLowerCase();
          document.getElementById(tbodyId).querySelectorAll('tr[data-search]').forEach(function(r){{
            r.style.display=r.dataset.search.includes(q)?'':'none';
          }});
        }}
        function openMarkEdit(id,intv,uexv){{
          document.getElementById('mark-edit-form').action=
            '{url_for("admin_mark_update",mid=0)}'.replace('/0','/'+id);
          document.getElementById('me-int').value=intv;
          document.getElementById('me-uex').value=uexv;
          document.getElementById('mark-modal').classList.add('open');
        }}
        function closeMarkEdit(){{document.getElementById('mark-modal').classList.remove('open')}}
        </script>"""
    # ── Analyzer ──────────────────────────────────────────────────────────
    elif view == "analyzer":
        gd=ctx["grade_dist"]; gmax=max(gd.values()) or 1
        gcolors={"O":"#15305a","A+":"#2b5290","A":"#5b84c4",
                 "B+":"#b8912f","B":"#d4b04a","C":"#8a94a6","F":"#b3261e"}
        grade_cols="".join(
            f'<div class="col"><div class="cnt">{n}</div>'
            f'<div class="bar2" style="height:{max(4,int(n/gmax*120))}px;'
            f'background:{gcolors.get(g,"#b8912f")};'
            f'box-shadow:0 -4px 10px {gcolors.get(g,"#b8912f")}66"></div>'
            f'<div class="lbl">{g}</div></div>'
            for g,n in gd.items())

        def res_chip(res):
            return "<span class='chip good'>PASS</span>" if res=="PASS" else "<span class='chip bad'>FAIL</span>"

        top_rows="".join(
            f"<tr><td>{i+1}</td><td><span class='chip'>{h(r['student_id'])}</span></td>"
            f"<td>{h(r['name'])}</td><td>{h(r['course'])}</td><td>{r['sem']}</td>"
            f"<td><strong>{r['percentage']}%</strong></td><td>{r['sgpa']}</td><td>{r['cgpa']}</td></tr>"
            for i,r in enumerate(ctx["top"])
        ) or "<tr><td colspan='8' style='color:var(--muted)'>No data</td></tr>"
        bot_rows="".join(
            f"<tr><td>{i+1}</td><td><span class='chip'>{h(r['student_id'])}</span></td>"
            f"<td>{h(r['name'])}</td><td>{h(r['course'])}</td><td>{r['sem']}</td>"
            f"<td><strong>{r['percentage']}%</strong></td><td>{res_chip(r['result'])}</td></tr>"
            for i,r in enumerate(ctx["bottom"])
        ) or "<tr><td colspan='7' style='color:var(--muted)'>No data</td></tr>"
        weak_rows="".join(
            f"<tr><td><span class='chip bad'>{h(r['code'])}</span></td><td>{h(r['name'])}</td>"
            f"<td>{r['n']}</td><td>{r['avg']}</td><td>{r['fails']}</td><td>{r['fail_pct']}%</td></tr>"
            for r in ctx["weakest"]
        ) or "<tr><td colspan='6' style='color:var(--muted)'>No data</td></tr>"
        strong_rows="".join(
            f"<tr><td><span class='chip good'>{h(r['code'])}</span></td><td>{h(r['name'])}</td>"
            f"<td>{r['n']}</td><td>{r['avg']}</td></tr>"
            for r in ctx["strongest"]
        ) or "<tr><td colspan='4' style='color:var(--muted)'>No data</td></tr>"
        crs_opts="<option value=''>All Courses</option>"+"".join(
            f"<option value='{h(c)}' {'selected' if c==ctx['f_course'] else ''}>{h(c)}</option>"
            for c in ctx["all_courses"])
        sem_opts="<option value=''>All Semesters</option>"+"".join(
            f"<option value='{s}' {'selected' if str(s)==ctx['f_sem'] else ''}>Semester {s}</option>"
            for s in ctx["all_sems"])
        total=ctx["total"] or 1
        pp=round(ctx["pass_n"]*100/total,1); fp=round(ctx["fail_n"]*100/total,1)
        exp_url=h(url_for("admin_analyzer")+"?"+urlencode(
            {"export":"csv","course":ctx["f_course"],"semester":ctx["f_sem"]}))
        body=f"""
        <div class="topbar"><h2>Result Analyzer</h2>
          <a class="btn ghost" href="{exp_url}">⬇ Export CSV</a></div>
        <div class="card"><h3>Filters</h3>
          <form method="get" class="form-row">
            <div class="field"><label>Course</label>
              <select name="course">{crs_opts}</select></div>
            <div class="field"><label>Semester</label>
              <select name="semester">{sem_opts}</select></div>
            <div class="field" style="align-self:end">
              <button class="btn" type="submit">Apply</button></div>
          </form>
        </div>
        <div class="stat-grid">
          <div class="stat"><div class="k">Students Analyzed</div><div class="v">{ctx['total']}</div></div>
          <div class="stat"><div class="k">Overall Average</div><div class="v">{ctx['overall']}%</div></div>
          <div class="stat"><div class="k">Passed</div><div class="v">{ctx['pass_n']}</div></div>
          <div class="stat"><div class="k">Failed</div><div class="v">{ctx['fail_n']}</div></div>
        </div>
        <div class="card"><h3>Pass / Fail Distribution</h3>
          <div class="bar">
            <div class="seg" style="width:{pp}%;background:linear-gradient(90deg,#1f7a4d,#2f7d5b)">&nbsp;{ctx['pass_n']} Pass ({pp}%)</div>
            <div class="seg" style="width:{fp}%;background:linear-gradient(90deg,#8e1b15,#b3261e)">&nbsp;{ctx['fail_n']} Fail ({fp}%)</div>
          </div>
        </div>
        <div class="card"><h3>Grade Distribution</h3>
          <div class="grade-bar">{grade_cols}</div>
        </div>
        <div class="grid-2">
          <div class="card"><h3>&#127942; Top 10 Performers</h3>
            <div style="overflow-x:auto">
            <table><thead><tr><th>#</th><th>ID</th><th>Name</th><th>Course</th>
              <th>Sem</th><th>%</th><th>SGPA</th><th>CGPA</th></tr></thead>
            <tbody>{top_rows}</tbody></table></div></div>
          <div class="card"><h3>⚠ Needs Attention</h3>
            <div style="overflow-x:auto">
            <table><thead><tr><th>#</th><th>ID</th><th>Name</th><th>Course</th>
              <th>Sem</th><th>%</th><th>Result</th></tr></thead>
            <tbody>{bot_rows}</tbody></table></div></div>
        </div>
        <div class="grid-2">
          <div class="card"><h3>Weakest Subjects</h3>
            <div style="overflow-x:auto">
            <table><thead><tr><th>Code</th><th>Subject</th><th>N</th>
              <th>Avg</th><th>Fails</th><th>Fail %</th></tr></thead>
            <tbody>{weak_rows}</tbody></table></div></div>
          <div class="card"><h3>Strongest Subjects</h3>
            <div style="overflow-x:auto">
            <table><thead><tr><th>Code</th><th>Subject</th><th>N</th><th>Avg</th></tr></thead>
            <tbody>{strong_rows}</tbody></table></div></div>
        </div>"""

    # ── Security ──────────────────────────────────────────────────────────
    elif view == "security":
        fl_text = ctx.get("flash_text","")
        fl_type = ctx.get("flash_type","ok")
        if fl_text:
            flash_html = (f'<div class="success">{h(fl_text)}</div>' if fl_type=="ok"
                          else f'<div class="error">{h(fl_text)}</div>')
        else:
            flash_html = ""

        def _sl(v): return str(v or "").lower()

        # Build students JSON for JS filtering by course
        students_json = _script_json([
            {"id":s["id"],"sid":s["student_id"],"name":s["full_name"],
             "course":s["course"],"sem":s["semester"]}
            for s in ctx["students"]
        ])
        # ██ FIX: this was computed as a local variable but never written
        # back into ctx, so the shared substitution step below always fell
        # back to "[]" for __SEC_STUDENTS_JSON__ — the student dropdown was
        # populated with an empty list no matter how many students existed. ██
        ctx["students_json"] = students_json

        # Course options
        course_opts = "".join(
            f"<option value='{h(c['course'])}'>{h(c['course'])}</option>"
            for c in ctx.get("courses",[])
        )

        rows="".join(
            f"<tr data-search=\"{h(_sl(l['student_id']))} {h(_sl(l['full_name']))} {h(_sl(l['ip_address']))}\""
            f"><td>{h(l['changed_at'])}</td><td><span class='chip'>{h(l['student_id'])}</span></td>"
            f"<td>{h(l['full_name'])}</td><td>{h(l['ip_address'] or '—')}</td></tr>"
            for l in ctx["logs"]
        ) or "<tr><td colspan='4' style='color:var(--muted)'>No password changes yet.</td></tr>"
        total_logs = len(ctx["logs"])

        body=f"""
        <div class="topbar"><h2>Security &amp; Password Management</h2></div>
        {flash_html}



        <!-- Reset Password card -->
        <div class="card">
          <h3>&#128273; Reset Student Password</h3>
          <p style="color:var(--muted);font-size:13px;margin-bottom:16px">
            Step 1: search and/or filter by course. Step 2: pick the student. Step 3: enter new password and click Reset.
          </p>

          <form method="post" id="reset-form"
            action="{url_for('admin_student_reset_password')}"
            onsubmit="return validateReset(event)">
            <div class="form-row">
              <!-- Step 1: Search + course filter -->
              <div class="field">
                <label>1. Search Student</label>
                <input id="reset-search" type="text" placeholder="Name or Student ID…"
                  oninput="filterStudentsByCoarse(document.getElementById('reset-course').value)"
                  style="width:100%">
              </div>
              <div class="field">
                <label>Course (optional filter)</label>
                <select id="reset-course" onchange="filterStudentsByCoarse(this.value)"
                  style="width:100%">
                  <option value="">— All Courses —</option>
                  {course_opts}
                </select>
              </div>
              <!-- Step 2: Student dropdown (filtered by search + course) -->
              <div class="field">
                <label>2. Select Student
                  <span id="stu-count-badge"
                    style="color:var(--muted);font-weight:400;font-size:11px;margin-left:6px"></span>
                </label>
                <select id="reset-stu-sel" name="student_id" required
                  onchange="setResetAction(this.value)" style="width:100%">
                  <option value="">— Select student —</option>
                </select>
              </div>
              <!-- Step 3: New password -->
              <div class="field">
                <label>3. New Password (min 6 chars)</label>
                <input id="reset-pwd-inp" name="new_password" type="text" minlength="6"
                  placeholder="e.g. temp@1234" required
                  style="font-family:monospace;letter-spacing:.04em;width:100%">
              </div>
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px">
              <button class="btn" type="submit" id="reset-btn">&#128273; Reset Password</button>
              <button class="btn ghost" type="button"
                onclick="clearResetForm()"
                style="white-space:nowrap">&#10006; Reset Form</button>
              <span id="reset-sel-info"
                style="color:var(--muted);font-size:13px;margin-left:8px"></span>
            </div>
            <p style="color:var(--muted);font-size:12px;margin-top:10px">
              &#128161; After resetting, share the new password with the student directly —
              existing passwords are never shown here.
            </p>
          </form>

          <script>
          var _allStudents=__SEC_STUDENTS_JSON__;

          function filterStudentsByCoarse(course){{
            var sel=document.getElementById('reset-stu-sel');
            var prevVal=sel.value;
            sel.innerHTML='<option value="">— Select student —</option>';
            var badge=document.getElementById('stu-count-badge');
            var qEl=document.getElementById('reset-search');
            var q=qEl?qEl.value.toLowerCase().trim():'';
            var filtered=_allStudents.filter(function(s){{
              var matchCourse=!course||s.course===course;
              var matchQ=!q||s.sid.toLowerCase().includes(q)||s.name.toLowerCase().includes(q);
              return matchCourse&&matchQ;
            }});
            filtered.forEach(function(s){{
              var o=document.createElement('option');
              o.value=s.id;
              o.textContent=s.sid+' — '+s.name+' (S'+s.sem+')';
              o.dataset.course=s.course;
              sel.appendChild(o);
            }});
            badge.textContent=filtered.length?'('+filtered.length+' student'+(filtered.length===1?'':'s')+')':'(none)';
            /* Keep the current selection if it's still in the filtered list */
            var stillThere=filtered.some(function(s){{return String(s.id)===String(prevVal);}});
            if(prevVal&&stillThere){{
              sel.value=prevVal;
              setResetAction(prevVal);
            }} else {{
              document.getElementById('reset-sel-info').textContent='';
            }}
          }}

          function setResetAction(sid){{
            var info=document.getElementById('reset-sel-info');
            if(sid){{
              var found=_allStudents.find(function(s){{return String(s.id)===String(sid);}});
              info.textContent=found?('Selected: '+found.name+' ('+found.sid+')'):'';
            }} else {{
              info.textContent='';
            }}
          }}

          function validateReset(e){{
            var sid=document.getElementById('reset-stu-sel').value;
            var pwd=document.getElementById('reset-pwd-inp').value.trim();
            if(!sid){{e.preventDefault();alert('Please select a student first.');return false;}}
            if(pwd.length<6){{e.preventDefault();alert('Password must be at least 6 characters.');return false;}}
            if(!confirm('Reset password for selected student?')){{e.preventDefault();return false;}}
            return true;
          }}

          function clearResetForm(){{
            document.getElementById('reset-course').value='';
            document.getElementById('reset-search').value='';
            filterStudentsByCoarse('');
            document.getElementById('reset-pwd-inp').value='';
            document.getElementById('reset-sel-info').textContent='';
          }}

          /* Initialise dropdown with all students on load */
          document.addEventListener('DOMContentLoaded',function(){{
            filterStudentsByCoarse('');
          }});
          </script>
        </div>

        <!-- Password Change Log -->
        <div class="card">
          <div style="display:flex;align-items:center;justify-content:space-between;
            margin-bottom:14px;flex-wrap:wrap;gap:10px">
            <h3 style="margin:0">&#128203; Password Change Log
              <span style="font-size:12px;font-weight:400;color:var(--muted);margin-left:8px">
                ({total_logs} record(s))
              </span>
            </h3>
            <span style="color:var(--muted);font-size:13px">{total_logs} record(s)</span>
          </div>
          <p style="color:var(--muted);font-size:13px;margin-bottom:14px">
            Every password change — by student or by admin — is recorded here.
          </p>
          <div style="overflow-x:auto">
          <table><thead><tr><th>Timestamp</th><th>Student ID</th>
            <th>Name</th><th>Changed By / IP</th></tr></thead>
          <tbody id="sec-log-tbody">{rows}</tbody></table></div>
        </div>
        <script>
        function filterTable(inputId,tbodyId){{
          var q=document.getElementById(inputId).value.toLowerCase();
          document.getElementById(tbodyId).querySelectorAll('tr[data-search]')
            .forEach(function(r){{r.style.display=r.dataset.search.includes(q)?'':'none';}});
        }}
        </script>"""
    # ── Replace JSON placeholders AFTER f-string build (avoids { } clash) ──
    _sj = ctx.get("subjects_json","[]")
    _stj = ctx.get("students_json","[]")
    _secj = ctx.get("students_json","[]")  # security uses same students data
    body = (body
        .replace("__SUBJECTS_JSON__",   _sj)
        .replace("__STUDENTS_JSON__",   _stj)
        .replace("__SEC_STUDENTS_JSON__", _secj)
    )

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Admin · {college}</title><style>{ADMIN_CSS}</style></head>
    <body><div class="layout">
      <aside class="sidebar">
        <div class="logo-area">{logo_tag}<span>Admin Panel</span></div>
        <nav>{sidebar_links}</nav>
        <a href="{url_for('admin_logout')}" class="logout-link">🚪 Sign Out</a>
      </aside>
      <main class="main">{body}</main>
    </div></body></html>"""


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import socket, logging
    db_mod.init_db()

    # Suppress werkzeug startup noise (keep errors visible)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    try:
        from flask import cli as _fc
        _fc.show_server_banner = lambda *a, **k: None
    except Exception:
        pass
    # NOTE: Do NOT set WERKZEUG_RUN_MAIN — it causes KeyError: WERKZEUG_SERVER_FD"

    try:
        _s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        _s.connect(("8.8.8.8",80)); lan_ip=_s.getsockname()[0]; _s.close()
    except Exception: lan_ip="127.0.0.1"

    with app.app_context():
        allow=", ".join(_allowed_entries())

    admin_url=f"http://127.0.0.1:5000{ADMIN_PREFIX}/login"
    lan_url  =f"http://{lan_ip}:5000{ADMIN_PREFIX}/login"

    # Write admin URL to file (never print it in console)
    file_txt=(
        f"ADMIN SERVER — KEEP PRIVATE\n"
        f"============================\n"
        f"Admin URL (localhost) : {admin_url}\n"
        f"Admin URL (LAN)       : {lan_url}\n"
        f"Default login         : admin / admin123\n"
        f"Allowed IPs           : {allow}\n"
    )
    admin_file=None
    for path in [os.path.join(db_mod.APP_DIR,"ADMIN_URL.txt"),
                 os.path.join(os.path.expanduser("~"),"Desktop","ADMIN_URL.txt")]:
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path,"w") as fh: fh.write(file_txt)
            admin_file=path; break
        except Exception: pass

    print("="*60)
    print("  Student Result Analyzer — Admin HTTP Server")
    print("-"*60)
    print(f"  Admin URL : PRIVATE — see file:")
    print(f"              {admin_file or 'could not create file'}")
    print(f"  Allowed from : {allow}")
    print(f"  Database     : {db_mod.DB_PATH}")
    print("="*60)

    app.run(debug=False, host="0.0.0.0", port=5000, use_reloader=False)
