"""
student_server.py  —  Student-only web portal
Run:  python student_server.py
Open on any device:  http://<your-pc-ip>:5001/
"""
import base64, secrets
from flask import Flask, Response, abort, g
import db_common as db_mod

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
# Own session-cookie name, distinct from the Admin server's. Browser cookies
# are scoped by hostname only — NOT by port — so if the Admin server
# (port 5000) and this Student server (port 5001) both used Flask's default
# cookie name ("session"), opening both in the same browser on the same PC/
# LAN IP would make logging into one silently overwrite the other's cookie.
# That is exactly what was causing "Admin keeps getting logged out when the
# Student portal is open too": the Student login's cookie was stomping the
# Admin login's cookie (or vice versa) because both were named "session".
app.config["SESSION_COOKIE_NAME"] = "sra_student_session"
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

def db():
    if "db" not in g:
        g.db = db_mod.get_connection()
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

@app.route("/asset/logo")
def asset_logo():
    b64  = db_mod.get_setting(db(), "logo_b64")
    mime = db_mod.get_setting(db(), "logo_mime") or "image/png"
    if not b64: abort(404)
    return Response(base64.b64decode(b64), mimetype=mime)

@app.route("/asset/bg")
def asset_bg():
    b64  = db_mod.get_setting(db(), "bg_b64")
    mime = db_mod.get_setting(db(), "bg_mime") or "image/png"
    if not b64: abort(404)
    return Response(base64.b64decode(b64), mimetype=mime)

# ── Import all student routes from student_app ──────────────────
# student_app.py already has login, verify, marksheet, change_password routes.
# We just re-register them on a new Flask app pointed at port 5001.
import student_app as _sa
app.before_request(_sa.same_origin_posts)

# Re-register routes
app.add_url_rule("/",                 "login",           _sa.login,           methods=["GET","POST"])
app.add_url_rule("/logout",           "logout",          _sa.logout)
app.add_url_rule("/forgot",           "forgot",          _sa.forgot,          methods=["GET","POST"])
app.add_url_rule("/verify",           "verify",          _sa.verify,          methods=["GET","POST"])
app.add_url_rule("/marksheet",        "marksheet",       _sa.marksheet)
app.add_url_rule("/change-password",  "change_password", _sa.change_password, methods=["POST"])

# ── PWA (installable "app icon" on students' phones) ─────────────────────
# student_server.py runs its own separate Flask app object, so — same as
# every other route above — these must be explicitly re-registered here too,
# or they'd only exist on student_app.py's own (unused-by-this-file) app
# instance and silently 404 for anyone browsing to this server.
app.add_url_rule("/manifest.json", "pwa_manifest",        _sa.pwa_manifest)
app.add_url_rule("/sw.js",         "pwa_service_worker",  _sa.pwa_service_worker)
app.add_url_rule("/icon.png",      "pwa_icon",            _sa.pwa_icon)

if __name__ == "__main__":
    import socket, logging
    db_mod.init_db()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        lan_ip = s.getsockname()[0]
        s.close()
    except Exception:
        lan_ip = "127.0.0.1"

    print("=" * 55)
    print("  Student Portal — Web Server")
    print("-" * 55)
    print(f"  Local:   http://127.0.0.1:5001/")
    print(f"  Mobile:  http://{lan_ip}:5001/")
    print(f"  (share the Mobile URL with students)")
    print(f"  Tip: on Android Chrome, open the Mobile URL, then")
    print(f"       ⋮ menu → 'Add to Home screen' to install it as an app.")
    print("=" * 55)
    app.run(debug=False, host="0.0.0.0", port=5001, use_reloader=False)