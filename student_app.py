"""
================================================================================
 STUDENT RESULT ANALYZER  —  Student Desktop App  (student_app.py)
--------------------------------------------------------------------------------
 Runs as a standalone desktop window (no browser, no visible URL).
 Package into a .exe with:
     pip install -r requirements.txt -r requirements-desktop.txt
     pyinstaller --onefile --noconsole --name StudentPortal student_app.py
 (or just double-click build_student_exe.bat)

 Default student login: student_id set by admin, initial password = student123
================================================================================
"""
import os, sys, base64, secrets, threading, json, struct, zlib, functools
import urllib.request, urllib.error
from functools import wraps
from html import escape
from urllib.parse import urlsplit
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, request, redirect, url_for, session, Response, abort, g
import db_common as db_mod

# ── Flask micro-server (local, no external access) ─────────────────────────
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
# Own session-cookie name, distinct from the Admin server's. Browser cookies
# are scoped by hostname only (not by port), so if this app's cookie had the
# same name as the Admin server's ("session", Flask's default), opening both
# in the same browser on the same machine/IP would make each login overwrite
# the other's cookie — the classic "Admin keeps logging me out" bug.
app.config["SESSION_COOKIE_NAME"] = "sra_student_session"

def db():
    if "db" not in g:
        g.db = db_mod.get_connection()
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def h(v):
    """HTML-escape any value before putting it into a page."""
    return escape("" if v is None else str(v))

def same_origin_posts():
    """Reject form posts sent from another website or port (CSRF)."""
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and urlsplit(origin).netloc != request.host:
        abort(403)

app.before_request(same_origin_posts)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

def student_required(f):
    @wraps(f)
    def w(*a, **k):
        pk = session.get("student_pk")
        # also sign out students the admin has since deleted
        if not pk or not db().execute("SELECT 1 FROM students WHERE id=?", (pk,)).fetchone():
            session.clear()
            return redirect(url_for("login"))
        return f(*a, **k)
    return w

# ── Asset routes ────────────────────────────────────────────────────────────
@app.route("/asset/logo")
def asset_logo():
    b64 = db_mod.get_setting(db(), "logo_b64")
    mime = db_mod.get_setting(db(), "logo_mime") or "image/png"
    if not b64: abort(404)
    return Response(base64.b64decode(b64), mimetype=mime)

@app.route("/asset/bg")
def asset_bg():
    b64 = db_mod.get_setting(db(), "bg_b64")
    mime = db_mod.get_setting(db(), "bg_mime") or "image/png"
    if not b64: abort(404)
    return Response(base64.b64decode(b64), mimetype=mime)

# ── PWA: installable "app icon on the home screen" support ─────────────────
# No new dependencies (Pillow etc.) — reuses the admin's uploaded college
# logo as the install icon when one exists; otherwise falls back to a
# small solid-brand-color PNG built by hand with the stdlib (zlib/struct),
# so the manifest never 404s even on a fresh install with no logo yet.
_BRAND_RGB = (27, 58, 102)  # classic navy, #1b3a66 — matches the CSS palette

@functools.lru_cache(maxsize=1)
def _fallback_icon_png(size=512, rgb=_BRAND_RGB):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data +
                struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff))
    sig  = b"\x89PNG\r\n\x1a\n"
    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
    row  = bytes([0]) + bytes(rgb) * size  # filter-byte 0 + solid RGB row
    idat = chunk(b"IDAT", zlib.compress(row * size, 9))
    iend = chunk(b"IEND", b"")
    return sig + ihdr + idat + iend

@app.route("/icon.png")
def pwa_icon():
    b64 = db_mod.get_setting(db(), "logo_b64")
    if b64:
        mime = db_mod.get_setting(db(), "logo_mime") or "image/png"
        return Response(base64.b64decode(b64), mimetype=mime)
    return Response(_fallback_icon_png(), mimetype="image/png")

@app.route("/manifest.json")
def pwa_manifest():
    college = db_mod.get_setting(db(), "college_name", "College")
    manifest = {
        "name": f"{college} Student Portal",
        "short_name": "Marksheet",
        "description": "View your marksheet and manage your student account.",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "portrait",
        "background_color": "#f8fafc",
        "theme_color": "#1b3a66",
        "icons": [
            {"src": "/icon.png", "sizes": "any", "type": "image/png", "purpose": "any"}
        ]
    }
    return Response(json.dumps(manifest), mimetype="application/manifest+json")

@app.route("/sw.js")
def pwa_service_worker():
    # Network-first for everything — this is an authenticated portal, so the
    # service worker deliberately does NOT cache login/marksheet pages (that
    # could show stale data after logout or a password change). It only
    # exists to satisfy Chrome's "installable" requirement and to precache
    # the small static shell (manifest + icon).
    js = """
const CACHE = "portal-shell-v1";
const SHELL = ["/manifest.json", "/icon.png"];
self.addEventListener("install", e => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)));
});
self.addEventListener("activate", e => { self.clients.claim(); });
self.addEventListener("fetch", e => {
  e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
});
""".strip()
    return Response(js, mimetype="application/javascript")

# ── Auth routes ─────────────────────────────────────────────────────────────
@app.route("/", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        sid = request.form.get("student_id", "").strip()
        pwd = request.form.get("password", "")
        row = db().execute("SELECT * FROM students WHERE student_id=?", (sid,)).fetchone()
        if row and check_password_hash(row["password_hash"], pwd):
            session.clear()
            session["student_pk"]   = row["id"]
            session["student_name"] = row["full_name"]
            return redirect(url_for("verify"))
        error = "Invalid Student ID or password."
    college  = db_mod.get_setting(db(), "college_name", "College")
    logo_url = url_for("asset_logo") if db_mod.get_setting(db(), "logo_b64") else ""
    return page(college, logo_url, "login", error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    msg = is_error = False
    if request.method == "POST":
        sid = request.form.get("student_id", "").strip()
        mom = request.form.get("mother_name", "").strip()
        seat = request.form.get("seat_no", "").strip()
        new = request.form.get("new_password", "")
        row = db().execute(
            "SELECT * FROM students WHERE student_id=? AND lower(mother_name)=lower(?) "
            "AND lower(seat_no)=lower(?)",
            (sid, mom, seat)).fetchone()
        if row and len(new) >= 6:
            db().execute("UPDATE students SET password_hash=? WHERE id=?",
                         (generate_password_hash(new), row["id"]))
            db().execute(
                "INSERT INTO password_changes(student_pk,student_id,full_name,ip_address) VALUES(?,?,?,?)",
                (row["id"], row["student_id"], row["full_name"], request.remote_addr))
            db().commit()
            msg = "Password updated successfully. You can now sign in."
        else:
            msg = "Verification failed or password too short (min 6 characters)."; is_error = True
    college  = db_mod.get_setting(db(), "college_name", "College")
    logo_url = url_for("asset_logo") if db_mod.get_setting(db(), "logo_b64") else ""
    return page(college, logo_url, "forgot", message=msg, is_error=is_error)

@app.route("/verify", methods=["GET", "POST"])
@student_required
def verify():
    error = ""
    if request.method == "POST":
        seat = request.form.get("seat_no", "").strip()
        mom  = request.form.get("mother_name", "").strip()
        row  = db().execute("SELECT * FROM students WHERE id=?", (session["student_pk"],)).fetchone()
        if row and (row["seat_no"] or "").lower() == seat.lower() and (row["mother_name"] or "").lower() == mom.lower():
            session["verified"] = True
            return redirect(url_for("marksheet"))
        error = "Seat number or Mother's name does not match."
    college  = db_mod.get_setting(db(), "college_name", "College")
    logo_url = url_for("asset_logo") if db_mod.get_setting(db(), "logo_b64") else ""
    return page(college, logo_url, "verify", error=error)

@app.route("/marksheet")
@student_required
def marksheet():
    if not session.get("verified"):
        return redirect(url_for("verify"))
    row    = db().execute("SELECT * FROM students WHERE id=?", (session["student_pk"],)).fetchone()
    sheet  = db_mod.compute_marksheet(db(), row["id"])
    college  = db_mod.get_setting(db(), "college_name", "College")
    logo_url = url_for("asset_logo") if db_mod.get_setting(db(), "logo_b64") else ""
    bg_url   = url_for("asset_bg")   if db_mod.get_setting(db(), "bg_b64")   else ""
    try:
        bg_opacity = max(0, min(100, int(db_mod.get_setting(db(), "bg_opacity", "50")))) / 100
    except (ValueError, TypeError):
        bg_opacity = 0.50
    bg_size = db_mod.get_setting(db(), "bg_size", "cover") or "cover"
    if bg_size not in ("cover", "contain"):
        bg_size = "cover"
    return page(college, logo_url, "marksheet", student=row, sheet=sheet,
                bg_url=bg_url, bg_opacity=bg_opacity, bg_size=bg_size,
                pwd_msg=session.pop("pwd_msg", ""))

@app.route("/change-password", methods=["POST"])
@student_required
def change_password():
    old = request.form.get("old_password", "")
    new = request.form.get("new_password", "")
    row = db().execute("SELECT * FROM students WHERE id=?", (session["student_pk"],)).fetchone()
    if row and check_password_hash(row["password_hash"], old) and len(new) >= 6:
        db().execute("UPDATE students SET password_hash=? WHERE id=?",
                     (generate_password_hash(new), row["id"]))
        db().execute(
            "INSERT INTO password_changes(student_pk,student_id,full_name,ip_address) VALUES(?,?,?,?)",
            (row["id"], row["student_id"], row["full_name"], request.remote_addr))
        db().commit()
        session["pwd_msg"] = "Password changed successfully."
    else:
        session["pwd_msg"] = "Password NOT changed: check your current password (new one needs 6+ characters)."
    return redirect(url_for("marksheet"))

# ── CSS ─────────────────────────────────────────────────────────────────────
CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');

/* ── Student Portal: Classic Institutional theme — Navy + Gold on white ── */
:root{
  --primary:#1b3a66;--primary-2:#244a82;--primary-50:#eaf0f8;
  --navy:#0f2340;--navy-2:#15305a;
  --accent:#b8912f;--accent-2:#d4b04a;--accent-50:#f6efd9;
  --slate-50:#f6f8fb;--slate-100:#eef2f8;--slate-200:#dfe5ee;
  --slate-300:#c9d3e1;--slate-400:#8a94a6;--slate-600:#5b6778;--slate-800:#1a2233;
  --rose:#b3261e;--amber:#b8912f;
  --grad:linear-gradient(135deg,#15305a 0%,#2b5290 100%);
  --grad-gold:linear-gradient(135deg,#b8912f 0%,#d4b04a 100%);
  --glow:rgba(27,58,102,.22);
  --radius-card:16px;--radius-btn:8px;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{
  font-family:'Inter',system-ui,sans-serif;
  background:var(--slate-50);color:var(--slate-800);
  min-height:100vh;
  background-image:
    radial-gradient(ellipse 900px 600px at 0% -10%,rgba(27,58,102,.05),transparent 55%),
    radial-gradient(ellipse 700px 500px at 100% 100%,rgba(184,145,47,.06),transparent 55%);
}
a{color:var(--primary);text-decoration:none}
a:hover{color:var(--accent);text-decoration:underline}

/* ── Nav ── */
.nav{
  background:rgba(255,255,255,.94);backdrop-filter:blur(14px);
  border-bottom:1px solid var(--slate-200);
  position:sticky;top:0;z-index:100;
}
.nav-inner{
  max-width:1100px;margin:0 auto;padding:14px 24px;
  display:flex;align-items:center;justify-content:space-between;
}
.brand{
  display:flex;align-items:center;gap:10px;
  font-weight:800;font-size:17px;
  background:var(--grad);-webkit-background-clip:text;
  background-clip:text;color:transparent;
}
.brand img{height:36px;border-radius:10px;box-shadow:0 2px 8px rgba(27,58,102,.25)}

/* ── Buttons ── */
.btn{
  display:inline-flex;align-items:center;gap:6px;
  background:var(--grad);color:#fff;
  padding:10px 20px;border-radius:var(--radius-btn);border:0;
  cursor:pointer;font-weight:600;font-size:14px;
  box-shadow:0 4px 14px var(--glow);
  transition:transform .12s ease,box-shadow .12s ease;
  font-family:inherit;
}
.btn:hover{transform:translateY(-1px);box-shadow:0 8px 22px var(--glow);
  text-decoration:none;color:#fff}
.btn.ghost{
  background:transparent;color:var(--primary);
  border:1.5px solid var(--primary);box-shadow:none;
}
.btn.ghost:hover{background:var(--primary-50)}
.btn.sm{padding:7px 14px;font-size:13px;border-radius:8px}

/* ── Cards ── */
.container{max-width:1100px;margin:0 auto;padding:28px 24px}
.center-screen{
  min-height:calc(100vh - 64px);
  display:flex;align-items:center;justify-content:center;padding:24px;
}
.card{
  background:#fff;
  border:1px solid var(--slate-200);
  border-radius:var(--radius-card);
  padding:34px;
  box-shadow:0 4px 24px rgba(15,35,64,.08),0 1px 3px rgba(15,35,64,.04);
  transition:box-shadow .2s;
}
.card:hover{box-shadow:0 8px 32px rgba(15,35,64,.12)}

/* ── Forms ── */
.field{display:flex;flex-direction:column;gap:5px;margin-bottom:18px}
.field label{
  font-size:12px;font-weight:700;color:var(--slate-600);
  letter-spacing:.06em;text-transform:uppercase;
}
.field input,.field select{
  padding:12px 14px;border:1.5px solid var(--slate-200);
  border-radius:10px;font-size:15px;font-family:inherit;
  outline:none;background:var(--slate-50);color:var(--slate-800);
  transition:border-color .15s,box-shadow .15s;
}
.field input:focus,.field select:focus{
  border-color:var(--primary);
  box-shadow:0 0 0 4px rgba(27,58,102,.10);background:#fff;
}
.page-title{
  font-size:28px;font-weight:800;
  background:var(--grad);-webkit-background-clip:text;
  background-clip:text;color:transparent;margin-bottom:5px;
}
.page-sub{color:var(--slate-400);font-size:14px;margin-bottom:24px}

/* ── Alerts ── */
.error{background:#fff1f2;color:#9f1239;border:1px solid #fecdd3;
  padding:12px 15px;border-radius:10px;margin-bottom:16px;font-size:14px}
.success{background:var(--primary-50);color:#15305a;border:1px solid #c9d3e1;
  padding:12px 15px;border-radius:10px;margin-bottom:16px;font-size:14px}

/* ── Table ── */
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:11px 13px;border-bottom:1px solid var(--slate-100);text-align:left}
th{
  background:var(--primary-50);color:#15305a;
  font-weight:700;font-size:11.5px;
  text-transform:uppercase;letter-spacing:.06em;
}
tbody tr:hover td{background:var(--slate-50)}

/* ══════════════════════════════════════════════
   MARKSHEET  — proper layering for bg watermark
   ══════════════════════════════════════════════ */
.marksheet{
  --ms-bg:#ffffff;--ms-fg:#1a2233;--ms-soft:#5b6778;
  --ms-border:#e2e8f0;--ms-th-bg:#eaf0f8;--ms-th-fg:#15305a;
  --ms-row-alt:#f8fafc;
  --ms-tot-bg:linear-gradient(135deg,#eaf0f8,#f6efd9);
  --ms-tot-fg:#15305a;

  background:var(--ms-bg);color:var(--ms-fg);
  border:1px solid var(--ms-border);border-radius:16px;padding:32px;
  position:relative;overflow:hidden;
  /* ██ A4 SIZING: mirrors the print layout so screen and PDF match ██ */
  width:210mm;max-width:100%;min-height:297mm;height:auto;
  margin:0 auto;
  -webkit-print-color-adjust:exact !important;
  print-color-adjust:exact !important;
  color-adjust:exact !important;
}
/* Horizontally-scrollable outer wrapper so a full 210mm sheet never
   forces the page to overflow sideways on narrow/mobile screens */
.ms-page-outer{width:100%;overflow-x:auto;padding-bottom:4px}
.marksheet.dark-bg{
  --ms-bg:#0f2340;--ms-fg:#f1f5f9;--ms-soft:#8a94a6;
  --ms-border:#1e3a5f;--ms-th-bg:#15305a;--ms-th-fg:#d4b04a;
  --ms-row-alt:#15305a;
  --ms-tot-bg:linear-gradient(135deg,#15305a,#1b3a66);
  --ms-tot-fg:#d4b04a;
}
/* Background watermark wrapper — z-index:0 so it sits below content.
   Sized to exactly match the A4 .marksheet box (width:210mm on screen,
   210mm/297mm in print) so the image is never stretched or cropped
   inconsistently between the two. */
.ms-bg-wrap{
  position:absolute;inset:0;
  overflow:hidden;border-radius:16px;
  pointer-events:none;z-index:0;
  -webkit-print-color-adjust:exact !important;
  print-color-adjust:exact !important;
}
/* ██ Visibility is controlled by ONE knob: the admin's opacity setting,
   applied inline per-request (see page()). No compounding overlay on
   top of it, so the % the admin picks is the % that's actually visible. ██ */
.ms-bg-wrap img{
  width:100%;height:100%;
  object-fit:cover;object-position:center;
  display:block;
  opacity:0.50;
  -webkit-print-color-adjust:exact !important;
  print-color-adjust:exact !important;
  color-adjust:exact !important;
}
/* All direct marksheet children float above .ms-bg-wrap */
.marksheet > *:not(.ms-bg-wrap){position:relative;z-index:1}

.ms-head{
  display:flex;align-items:center;gap:16px;
  padding:12px 14px 16px;margin:-12px -14px 20px;
  border-bottom:3px solid;border-image:var(--grad-gold) 1;
  /* Readability backer — the watermark can sit at any opacity behind
     this without ever making the college name/logo hard to read */
  background:rgba(255,255,255,.80);border-radius:10px 10px 0 0;
}
.ms-head img{height:56px}
.ms-head h2{font-size:20px;font-weight:800;color:var(--ms-fg)}
.ms-sub{color:var(--ms-soft);font-size:12.5px;margin-top:3px}
.meta{
  display:grid;grid-template-columns:repeat(2,1fr);
  gap:6px 28px;margin-bottom:18px;font-size:13.5px;
  /* Readability backer — same reasoning as .ms-head above */
  background:rgba(255,255,255,.80);border-radius:10px;padding:12px 14px;
}
.marksheet.dark-bg .ms-head,.marksheet.dark-bg .meta{background:rgba(15,35,64,.72)}
.meta .lab{font-weight:700;color:var(--ms-soft)}
.marksheet table th{
  background:var(--ms-th-bg)!important;
  color:var(--ms-th-fg)!important;
  border-bottom:1px solid var(--ms-border);
}
.marksheet table td{border-bottom:1px solid var(--ms-border);color:var(--ms-fg)}
.marksheet tbody tr:nth-child(even) td{background:var(--ms-row-alt)}
.totals{
  display:grid;grid-template-columns:repeat(4,1fr);
  gap:10px;margin-top:16px;
}
.totals .box{
  background:var(--ms-tot-bg);padding:14px;
  border-radius:12px;text-align:center;
  -webkit-print-color-adjust:exact !important;
  print-color-adjust:exact !important;
}
.totals .box span{font-size:11px;color:var(--ms-soft);display:block}
.totals .box strong{display:block;font-size:20px;color:var(--ms-tot-fg);margin-top:4px}

/* ── Print: full A4 ── */
@media print{
  html,body{margin:0!important;padding:0!important;background:#fff!important}
  body *{visibility:hidden!important}
  #ms-card,#ms-card *{visibility:visible!important}
  #ms-card{
    position:fixed!important;left:0!important;top:0!important;
    width:210mm!important;min-height:297mm!important;height:auto!important;
    margin:0!important;padding:14mm!important;
    box-shadow:none!important;border:0!important;border-radius:0!important;
    overflow:visible!important;background:#fff!important;font-size:11pt!important;
    -webkit-print-color-adjust:exact!important;
    print-color-adjust:exact!important;color-adjust:exact!important;
  }
  #ms-card .ms-bg-wrap{
    border-radius:0!important;
    -webkit-print-color-adjust:exact!important;
    print-color-adjust:exact!important;
  }
  /* Opacity/fit are NOT hardcoded here — they come from the inline
     style on the img tag (set from the admin's saved settings in
     page()) so print always matches what the admin configured, and
     always matches the on-screen view. */
  #ms-card .ms-bg-wrap img{
    -webkit-print-color-adjust:exact!important;
    print-color-adjust:exact!important;
  }
  #ms-card table{width:100%!important;font-size:10pt!important}
  #ms-card th,#ms-card td{padding:6px 8px!important}
  #ms-card .totals{
    display:grid!important;grid-template-columns:repeat(4,1fr)!important;
    -webkit-print-color-adjust:exact!important;
    print-color-adjust:exact!important;
  }
  #ms-card .totals .box{
    -webkit-print-color-adjust:exact!important;
    print-color-adjust:exact!important;
  }
  .no-print{display:none!important}
  @page{size:A4 portrait;margin:0}
}

@media(max-width:720px){
  .container{padding:16px}
  .totals{grid-template-columns:repeat(2,1fr)}
  .meta{grid-template-columns:1fr}
  th,td{padding:8px;font-size:12px}
}
"""

# ── HTML page builder ────────────────────────────────────────────────────────
def page(college, logo_url, view, **ctx):  # ctx includes bg_opacity
    college = h(college)
    logo_img = f'<img src="{logo_url}" alt="logo">' if logo_url else ""
    nav_logout = f"""
    <div class="nav no-print"><div class="nav-inner">
      <div class="brand">{logo_img}{college}</div>
      <div style="display:flex;align-items:center;gap:12px">
        <span style="font-size:13.5px;color:#5b6778">Hi, {h(session.get("student_name",""))}</span>
        <a href="{url_for("logout")}" class="btn ghost sm">Logout</a>
      </div>
    </div></div>"""
    nav_plain = f"""
    <div class="nav"><div class="nav-inner">
      <div class="brand">{logo_img}{college}</div>
      <span style="font-size:13px;color:#8a94a6">Student Portal</span>
    </div></div>"""

    body = ""

    if view == "login":
        err = f'<div class="error">{ctx["error"]}</div>' if ctx.get("error") else ""
        body = f"""
        {nav_plain}
        <div class="center-screen">
          <div class="card" style="width:440px;max-width:100%">
            <p class="page-title">Welcome back</p>
            <p class="page-sub">Sign in to {college} to view your marksheet.</p>
            {err}
            <form method="post" onsubmit="return!!document.getElementById('sid').value.trim()&&!!document.getElementById('pwd').value">
              <div class="field"><label>Student ID</label>
                <input id="sid" name="student_id" autocomplete="username" required></div>
              <div class="field"><label>Password</label>
                <input id="pwd" name="password" type="password" autocomplete="current-password" required></div>
              <button class="btn" type="submit" style="width:100%;justify-content:center">Sign in</button>
            </form>
            <p style="margin-top:16px;font-size:13.5px;color:#8a94a6">
              Forgot password? <a href="{url_for("forgot")}">Reset it here</a>
            </p>
          </div>
        </div>"""

    elif view == "forgot":
        msg = ctx.get("message", "")
        alert = (f'<div class="error">{msg}</div>' if ctx.get("is_error")
                 else f'<div class="success">{msg}</div>') if msg else ""
        body = f"""
        {nav_plain}
        <div class="center-screen">
          <div class="card" style="width:460px;max-width:100%">
            <p class="page-title">Reset Password</p>
            <p class="page-sub">Verify your identity, then set a new password.</p>
            {alert}
            <form method="post">
              <div class="field"><label>Student ID</label><input name="student_id" required></div>
              <div class="field"><label>Mother's Name</label><input name="mother_name" required></div>
              <div class="field"><label>Seat Number</label><input name="seat_no" required></div>
              <div class="field"><label>New Password (min 6 chars)</label>
                <input name="new_password" type="password" minlength="6" required></div>
              <button class="btn" type="submit" style="width:100%;justify-content:center">Update Password</button>
            </form>
            <p style="margin-top:16px;font-size:13.5px">
              <a href="{url_for("login")}">← Back to sign in</a>
            </p>
          </div>
        </div>"""

    elif view == "verify":
        err = f'<div class="error">{ctx["error"]}</div>' if ctx.get("error") else ""
        body = f"""
        {nav_logout}
        <div class="center-screen">
          <div class="card" style="width:460px;max-width:100%">
            <p class="page-title">Identity Check</p>
            <p class="page-sub">Confirm your details to view your marksheet.</p>
            {err}
            <form method="post">
              <div class="field"><label>Seat Number</label><input name="seat_no" required></div>
              <div class="field"><label>Mother's Name</label><input name="mother_name" required></div>
              <button class="btn" type="submit" style="width:100%;justify-content:center">View Marksheet</button>
            </form>
          </div>
        </div>"""

    elif view == "marksheet":
        st      = ctx["student"]
        sh      = ctx["sheet"]
        bg_url  = ctx.get("bg_url", "")
        res_col = "#1f7a4d" if sh["result"] == "PASS" else ("#b3261e" if sh["result"] == "FAIL" else "#8a94a6")

        def _gc(g): return "#1f7a4d" if g != "F" else "#b3261e"
        def _row(s):
            gc = _gc(s['grade'])
            return (f"<tr><td>{h(s['sub_code'])}</td><td>{h(s['sub_name'])}</td>"
                    f"<td>{s['sem']}</td><td>{s['credits']}</td>"
                    f"<td>{s['int']}</td><td>{s['uex']}</td>"
                    f"<td><strong>{s['tot']}</strong></td>"
                    f'<td style="font-weight:700;color:{gc}">{s["grade"]}</td>'
                    f"<td>{s['gpa']}</td></tr>")
        rows_html = "".join(_row(s) for s in sh["subjects"]) or \
            "<tr><td colspan='9' style='text-align:center;color:#8a94a6;padding:20px'>No marks recorded yet.</td></tr>"

        # Wrap the bg image in .ms-bg-wrap.
        # bg_opacity and bg_size come from the admin's saved Settings, and
        # are applied inline so screen view, print, and the saved PDF all
        # render identically — this is the single source of truth for both.
        _opac = ctx.get("bg_opacity", 0.50)
        _size = ctx.get("bg_size", "cover")
        bg_img_tag = (
            f'<div class="ms-bg-wrap"><img src="{bg_url}" alt="" '
            f'style="opacity:{_opac:.2f}!important;object-fit:{_size}!important"></div>'
            if bg_url else ""
        )

        # Pending-subjects note (subjects with no marks entered yet aren't
        # counted in the totals below).
        _pend = sh.get("pending_subjects", 0)
        pending_note_html = (
            f'<p style="font-size:12px;color:var(--slate-400);margin-top:10px">'
            f'{_pend} subject(s) awaiting marks &#8212; not included in the totals below yet.</p>'
            if _pend else "")

        _msg = ctx.get("pwd_msg", "")
        pwd_note_html = (
            f'<div class="{"error" if "NOT" in _msg else "success"} no-print">{h(_msg)}</div>'
            if _msg else "")

        body = (
            nav_logout +
            f"""
        <div class="container">
          <div class="no-print" style="display:flex;justify-content:space-between;
            align-items:center;margin-bottom:18px;flex-wrap:wrap;gap:10px">
            <div>
              <p class="page-title">Your Marksheet</p>
              <p class="page-sub">{college} &#8212; Official Statement of Marks</p>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <button class="btn" onclick="window.print()">&#128424; Print / Save PDF</button>
              <button class="btn ghost" onclick="openPwdDlg()">&#128273; Change Password</button>
            </div>
          </div>

          {pwd_note_html}
          <div class="ms-page-outer">
          <div id="ms-card" class="marksheet">
            {bg_img_tag}
            <div class="ms-head">
              {logo_img}
              <div>
                <h2>{college}</h2>
                <div class="ms-sub">Official Statement of Marks</div>
              </div>
            </div>
            <div class="meta">
              <div><span class="lab">Seat No.: </span>{h(st['seat_no'])}</div>
              <div><span class="lab">Student ID: </span>{h(st['student_id'])}</div>
              <div><span class="lab">Candidate Name: </span>{h(st['full_name'])}</div>
              <div><span class="lab">Mother\'s Name: </span>{h(st['mother_name'])}</div>
              <div><span class="lab">Course: </span>{h(st['course'])}</div>
              <div><span class="lab">Semester: </span>{h(st['semester'])}</div>
            </div>
            <div style="overflow-x:auto">
              <table>
                <thead><tr>
                  <th>Code</th><th>Subject</th><th>Sem</th><th>Credits</th>
                  <th>INT</th><th>UEX</th><th>Total</th><th>Grade</th><th>GPA</th>
                </tr></thead>
                <tbody>{rows_html}</tbody>
              </table>
            </div>
            {pending_note_html}
            <div class="totals">
              <div class="box"><span>Total Marks</span><strong>{sh["total_marks"]}/{sh["max_marks"]}</strong></div>
              <div class="box"><span>Percentage</span><strong>{sh["percentage"]}%</strong></div>
              <div class="box"><span>SGPA</span><strong>{sh["sgpa"]}</strong></div>
              <div class="box"><span>CGPA</span><strong>{sh["cgpa"]}</strong></div>
            </div>
            <p style="text-align:right;font-size:16px;font-weight:800;margin-top:18px;color:{res_col}">
              Result: {sh["result"]}
            </p>
          </div>
          </div>
        </div>

        <!-- Div-based modal — works in ALL embedded browsers including pywebview -->
        <div id="pwd-overlay" class="no-print"
          style="display:none;position:fixed;inset:0;z-index:9999;
            background:rgba(15,23,42,.55);backdrop-filter:blur(6px);
            align-items:center;justify-content:center">
          <div style="background:#fff;border-radius:20px;padding:32px;
            width:min(440px,92vw);box-shadow:0 24px 72px rgba(15,23,42,.35);
            position:relative">
            <h3 style="font-size:18px;font-weight:700;color:#1a2233;
              margin:0 0 22px">&#128273; Change Password</h3>
            <form method="post" action="{url_for('change_password')}">
              <div class="field">
                <label>Current Password</label>
                <input name="old_password" type="password"
                  autocomplete="current-password" required>
              </div>
              <div class="field">
                <label>New Password (min 6 chars)</label>
                <input name="new_password" type="password"
                  autocomplete="new-password" minlength="6" required>
              </div>
              <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:18px">
                <button type="button" class="btn ghost sm"
                  onclick="closePwdDlg()">Cancel</button>
                <button class="btn sm" type="submit">Update Password</button>
              </div>
            </form>
          </div>
        </div>

        <style>
        /* pwd-overlay is controlled via JS style.display */
        .dlg-btns{{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}}
        /* NOTE: print rules for #ms-card live once, in the shared top-level
           CSS constant above — duplicating a second @media print block here
           previously risked the two drifting out of sync (e.g. a stale
           hardcoded opacity), so it's intentionally not repeated. */
        </style>

        <script>
        function openPwdDlg(){{
          var o=document.getElementById(\'pwd-overlay\');
          if(!o) return;
          o.style.display=\'flex\';
          o.style.alignItems=\'center\';
          o.style.justifyContent=\'center\';
          var inp=o.querySelector(\'input[type=password]\');
          if(inp) setTimeout(function(){{inp.focus();}},60);
        }}
        function closePwdDlg(){{
          var o=document.getElementById(\'pwd-overlay\');
          if(o){{ o.style.display=\'none\'; }}
          var frm=o&&o.querySelector(\'form\');
          if(frm) frm.reset();
        }}
        /* Close on backdrop click and Escape key */
        (function(){{
          var ov=document.getElementById(\'pwd-overlay\');
          if(!ov) return;
          ov.addEventListener(\'click\',function(e){{
            if(e.target===ov) closePwdDlg();
          }});
          document.addEventListener(\'keydown\',function(e){{
            if(e.key===\'Escape\') closePwdDlg();
          }});
        }})();
        </script>"""
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{college} — Student Portal</title>
<link rel="manifest" href="/manifest.json">
<meta name="theme-color" content="#1b3a66">
<link rel="icon" href="/icon.png">
<link rel="apple-touch-icon" href="/icon.png">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="{college}">
<style>{CSS}</style></head>
<body>{body}
<script>
if ('serviceWorker' in navigator) {{
  window.addEventListener('load', function() {{
    navigator.serviceWorker.register('/sw.js').catch(function(){{}});
  }});
}}
</script>
</body></html>"""


# ── Entry point ─────────────────────────────────────────────────────────────
def start_server(port=54321):
    """Start the Flask server on a random local-only port.

    Still used when running student_app.py directly for local/offline
    testing, and it's exactly what powers student_server.py's routes — left
    completely untouched. The desktop EXE (main(), below) no longer calls
    this by default: it connects to the shared Student Server over the network
    instead, so it never carries its own copy of the data.
    """
    import logging
    log = logging.getLogger("werkzeug")
    log.setLevel(logging.ERROR)
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)


# ── Desktop EXE: thin shell over the shared Student Server ───────────────────
# The EXE holds NO database and runs NO local Flask server of its own — it
# just points a native window at the Student Server's address (the same
# address you'd type into a browser, e.g. http://192.168.1.42:5001/) and
# reloads it fresh every time it's opened. Every admin-side change (marks,
# settings, branding, a password reset) is visible on the very next open or
# page refresh, with nothing to rebuild or reinstall — the same way a
# browser tab never goes stale.
#
# The one thing that lives on the student's machine is which server address
# to use, saved locally after they enter it once.
_CONFIG_DIR  = os.path.join(os.path.expanduser("~"), ".student_portal")
_CONFIG_FILE = os.path.join(_CONFIG_DIR, "server_config.json")

def _load_saved_server():
    try:
        with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
            url = (json.load(f).get("server_url") or "").strip()
            return url or None
    except Exception:
        return None

def _save_server(url):
    os.makedirs(_CONFIG_DIR, exist_ok=True)
    with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump({"server_url": url}, f)

def _clear_saved_server():
    try:
        os.remove(_CONFIG_FILE)
    except OSError:
        pass

def _normalize_server_url(raw):
    url = (raw or "").strip()
    if not url:
        return None
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url
    if not url.endswith("/"):
        url += "/"
    return url

def _check_server(url, timeout=4):
    """Confirm the server actually responds before we commit to it, and grab
    its branded name (via the manifest.json built for the PWA) for the
    window title. Returns (ok, name_or_error) — never raises.
    This is what makes a bad/changed/offline address fail with a clear
    message instead of silently opening a blank, broken window.
    """
    try:
        req = urllib.request.Request(url + "manifest.json",
                                      headers={"User-Agent": "StudentPortalDesktop"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
            return True, (data.get("name") or "Student Portal")
    except urllib.error.HTTPError:
        # Something answered, but it is not the Student Server (e.g. port 5000).
        return False, "That address is not the Student Portal. Use the Student Server address (port 5001)."
    except Exception:
        return False, "Couldn't reach that address. Check it and your network connection."

# Small one-time "connect" screen — same navy/gold branding as the rest of the
# app. Talks back to Python via pywebview's js_api bridge (not HTTP, since
# no server connection exists yet at this point).
_SETUP_HTML = """<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect — Student Portal</title>
<style>
  body{margin:0;font-family:-apple-system,Segoe UI,Inter,sans-serif;
    background:#f8fafc;display:flex;align-items:center;justify-content:center;
    height:100vh}
  .card{width:340px;padding:32px;text-align:center}
  h1{font-size:19px;color:#1b3a66;margin:0 0 6px}
  p{font-size:13px;color:#5b6778;margin:0 0 22px;line-height:1.5}
  input{width:100%;box-sizing:border-box;padding:12px 14px;font-size:14px;
    border:1px solid #e2e8f0;border-radius:10px;margin-bottom:14px}
  button{width:100%;padding:12px;font-size:14px;font-weight:600;color:#fff;
    background:#1b3a66;border:none;border-radius:10px;cursor:pointer}
  #err{color:#b3261e;font-size:12px;margin-top:10px;min-height:16px}
</style></head>
<body>
  <div class="card">
    <h1>Student Portal</h1>
    <p>Enter the college server address to connect.<br>Ask your admin if you're not sure.</p>
    <input id="u" placeholder="e.g. 192.168.1.42:5001"
      onkeydown="if(event.key==='Enter')connect()">
    <button onclick="connect()">Connect</button>
    <div id="err"></div>
  </div>
  <script>
    // true immediately when the bridge already exists (e.g. page re-written by
    // the gear button), otherwise wait for pywebview's ready event
    var _ready = !!(window.pywebview && window.pywebview.api);
    window.addEventListener('pywebviewready', function(){ _ready = true; });
    var _busy = false;   // blocks a 2nd call (Enter key repeat / double click)
    function connect(){
      if(_busy) return;
      if(!_ready || !window.pywebview){
        document.getElementById('err').innerText = 'Still starting up — try again in a second.';
        return;
      }
      var v = document.getElementById('u').value;
      var btn = document.querySelector('button');
      var err = document.getElementById('err');
      _busy = true;
      btn.disabled = true; btn.innerText = 'Connecting…'; err.innerText = '';
      window.pywebview.api.connect(v).then(function(res){
        if(res && res.ok && res.url){
          // The reply has been delivered, so it is now safe to leave this page.
          window.location.href = res.url;
          return;
        }
        err.innerText = (res && res.error) || 'Could not connect.';
        _busy = false; btn.disabled = false; btn.innerText = 'Connect';
      }).catch(function(e){
        err.innerText = 'Could not connect: ' + e;
        _busy = false; btn.disabled = false; btn.innerText = 'Connect';
      });
    }
  </script>
</body></html>"""


class _ConnectApi:
    """Exposed to the setup screen's JS as window.pywebview.api.connect()
    and window.pywebview.api.reset_server()."""
    def __init__(self):
        self.window = None  # set right after the window is created, below
        self.live = False   # True while the real portal (not the setup screen) is shown

    def on_loaded(self):
        """pywebview 'loaded' event: add the small gear button, but only on
        the live portal - never on the connect screen itself."""
        if self.live and self.window:
            _attach_change_server_button(self.window)

    def connect(self, raw_url):
        """Validates + saves the address and returns it. The setup page then
        navigates ITSELF (window.location.href) once it has received this
        reply.

        WHY: pywebview delivers a js_api return value by running JS in the
        calling page. If Python replaced that page first (load_url), the
        delivery failed with
            JavascriptException: window.pywebview._returnValuesCallbacks
            .connect.<id> is not a function
        A timer delay only hid this on fast PCs; letting the page navigate
        after the reply removes the race completely."""
        url = _normalize_server_url(raw_url)
        if not url:
            return {"ok": False, "error": "Please enter a server address."}
        ok, result = _check_server(url)
        if not ok:
            return {"ok": False, "error": result}
        _save_server(url)
        self.live = True                    # 'loaded' event will add the gear button
        # Window changes happen AFTER the reply has been delivered (never
        # inside this call), and a safety net opens the portal itself if the
        # page never navigated (e.g. the reply was lost).
        threading.Timer(0.5, self._resize, (1100, 780)).start()
        threading.Timer(self._FALLBACK_DELAY, self._ensure_portal_open, (url,)).start()
        return {"ok": True, "url": url}

    _FALLBACK_DELAY = 4.0

    def _resize(self, w, h):
        try:
            self.window.resize(w, h)
        except Exception:
            pass

    def _ensure_portal_open(self, url):
        """Safety net: if, a few seconds after a successful connect(), the
        window is still not on the portal, load it from Python. Does nothing
        in the normal case (the page already navigated itself)."""
        if not self.live or not self.window:
            return
        try:
            cur = self.window.get_current_url() or ""
        except Exception:
            return
        if cur.rstrip("/").startswith(url.rstrip("/")):
            return
        try:
            self.window.load_url(url)
        except Exception:
            pass

    def reset_server(self):
        """Called from the small injected 'Change Server' button on the live
        portal. Clears the saved address and hands back the connect screen's
        HTML, which the gear button writes into the page itself (same reason
        as connect(): Python must not swap the page before replying)."""
        _clear_saved_server()
        self.live = False
        threading.Timer(0.5, self._resize, (420, 440)).start()   # after the reply
        return {"ok": True, "html": _SETUP_HTML}


def _attach_change_server_button(window):
    """Injects a small floating 'Change Server' control into whatever page
    is currently loaded, and re-injects it after every navigation within
    the live portal (login → verify → marksheet, etc.) via the `loaded`
    event, so it's always available without editing the served pages."""
    js = """
(function(){
  var old = document.getElementById('__sp_change_server');
  if (old) old.remove();
  var b = document.createElement('div');
  b.id = '__sp_change_server';
  b.innerText = '⚙';
  b.title = 'Change Server';
  b.style.cssText = 'position:fixed;top:8px;right:8px;z-index:99999;'
    + 'width:30px;height:30px;line-height:30px;text-align:center;'
    + 'border-radius:8px;background:#eaf0f8;color:#1b3a66;font-size:16px;'
    + 'cursor:pointer;box-shadow:0 1px 3px rgba(0,0,0,.15)';
  b.onclick = function(){
    if (window.pywebview) {
      window.pywebview.api.reset_server().then(function(res){
        if (res && res.html) { document.open(); document.write(res.html); document.close(); }
      });
    }
  };
  document.body.appendChild(b);
})();
"""
    try:
        window.evaluate_js(js)
    except Exception:
        pass  # never let the overlay break the actual portal


_GUI = None  # set in main(): 'qt' when .NET is unusable


def _init_dotnet_runtime():
    """Load pythonnet's .NET runtime EXPLICITLY, before pywebview imports it.

    Fixes: RuntimeError: Failed to create a .NET runtime (coreclr) using the
    parameters {}.

    pythonnet/pywebview may pick 'coreclr' (modern .NET), which fails when no
    matching .NET runtime is installed — even if WebView2 is installed (those
    are two different things). Windows always has .NET Framework ('netfx'),
    so we load that first, and only try coreclr as a second choice. Once a
    runtime is loaded, pywebview's own later attempt is a harmless no-op.
    """
    if not sys.platform.startswith("win"):
        return True
    os.environ["PYTHONNET_RUNTIME"] = "netfx"   # force, don't just default
    try:
        from pythonnet import load
    except ImportError:
        return False
    for runtime in ("netfx", "coreclr"):
        try:
            load(runtime)
            return True
        except Exception as e:
            print(f"pythonnet runtime '{runtime}' failed: {e}")
    return False


def _qt_available():
    """True if a Qt binding + QtWebEngine is importable (no .NET needed)."""
    for mod in ("PyQt6.QtWebEngineWidgets", "PySide6.QtWebEngineWidgets",
                "PyQt5.QtWebEngineWidgets"):
        try:
            __import__(mod)
            import qtpy  # noqa: F401  (pywebview's Qt backend needs it)
            return True
        except Exception:
            continue
    return False


def _find_app_browser():
    """Path of Edge / Chrome if installed (Windows 10/11 always ships Edge)."""
    import shutil
    cands = []
    for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            cands += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                      os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")]
    for name in ("msedge", "microsoft-edge", "chrome", "google-chrome",
                 "chromium", "chromium-browser"):
        w = shutil.which(name)
        if w:
            cands.append(w)
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def _open_app_window(url):
    """Opens the portal in a standalone Edge/Chrome 'app mode' window: no
    address bar, no tabs, looks like a desktop app, and needs NO .NET / Qt.
    Returns True if it was launched."""
    exe = _find_app_browser()
    if not exe:
        return False
    try:
        import subprocess
        subprocess.Popen([exe, f"--app={url}", "--window-size=1100,780"])
        return True
    except Exception as e:
        print(f"Could not start app-mode window: {e}")
        return False


def _browser_fallback(saved=None):
    """Fallback if the native window can't start: open the portal in an
    Edge/Chrome app-mode window (looks like a desktop app), or in the normal
    default browser as a last resort. Asks for the server address if none
    is saved."""
    import webbrowser
    url = saved
    if not url:
        try:
            import tkinter as tk
            from tkinter import simpledialog, messagebox
            root = tk.Tk(); root.withdraw()
            while True:
                raw = simpledialog.askstring(
                    "Student Portal",
                    "Enter the college server address\n(e.g. 192.168.1.42:5001):",
                    parent=root)
                if raw is None:          # user cancelled
                    root.destroy(); return
                cand = _normalize_server_url(raw)
                ok, res = _check_server(cand) if cand else (False, "Enter an address.")
                if ok:
                    _save_server(cand); url = cand; break
                messagebox.showerror("Student Portal", res, parent=root)
            root.destroy()
        except Exception as e:
            print(f"Could not show the connect dialog: {e}")
            return
    if not _open_app_window(url):
        webbrowser.open(url)


def _start_webview(webview, saved=None):
    """Start the native window; if that fails for any reason, fall back to
    the default browser instead of crashing."""
    try:
        if _GUI:
            webview.start(gui=_GUI)
        else:
            webview.start()
    except Exception as e:
        print(f"Desktop window failed to start: {e}")
        _browser_fallback(saved)


def main():
    """Entry point. Never lets a .NET/pywebview failure crash the app: any
    error while creating or starting the native window falls back to the
    default browser."""
    try:
        _main_impl()
    except SystemExit:
        raise
    except Exception as e:
        print(f"Desktop window unavailable ({type(e).__name__}: {e}).\n"
              "Opening the portal in your browser instead.")
        _browser_fallback(_load_saved_server())


def _main_impl():
    # MUST run before pywebview is imported.
    global _GUI
    if not _init_dotnet_runtime():
        # .NET (pythonnet) is unusable on this PC -> use the Qt backend,
        # which needs no .NET at all.
        if _qt_available():
            _GUI = "qt"
            print("Using the Qt backend instead of .NET.")
        else:
            print("pythonnet/.NET is not usable and Qt is not installed.\n"
                  "To get the desktop window, run:\n"
                  "  pip install pywebview[qt] PyQt6 PyQt6-WebEngine qtpy\n"
                  "Opening the portal in an app-style window instead.")
            _browser_fallback(_load_saved_server())
            return

    try:
        import webview
    except ImportError:
        print("pywebview is not installed.\nRun:  pip install pywebview")
        sys.exit(1)

    saved = _load_saved_server()
    api = _ConnectApi()

    if saved:
        ok, result = _check_server(saved)
        if ok:
            window = webview.create_window(
                result, url=saved, js_api=api,
                width=1100, height=780, min_size=(800, 600), resizable=True,
            )
            api.window = window
            api.live = True
            window.events.loaded += api.on_loaded
            _start_webview(webview, saved)
            return
        # Saved address no longer reachable (IP changed, server down, etc.)
        # — fall through to the connect screen with it pre-filled, instead
        # of silently opening a broken window.
        _SETUP_HTML_PREFILLED = _SETUP_HTML.replace(
            'id="u" placeholder',
            f'id="u" value="{saved.rstrip("/").replace("http://","").replace("https://","")}" placeholder'
        ).replace(
            '<div id="err"></div>',
            f'<div id="err">Last-used address didn\'t respond — check it and try again.</div>'
        )
    else:
        _SETUP_HTML_PREFILLED = _SETUP_HTML

    window = webview.create_window(
        "Student Portal — Connect", html=_SETUP_HTML_PREFILLED, js_api=api,
        width=420, height=440, min_size=(380, 380), resizable=True,
    )
    api.window = window
    window.events.loaded += api.on_loaded   # gear button appears once connected
    _start_webview(webview)


if __name__ == "__main__":
    main()
