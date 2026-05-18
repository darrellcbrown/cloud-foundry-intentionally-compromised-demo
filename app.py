"""
TaskFlow — A simple task manager web app.

⚠️  INTENTIONALLY VULNERABLE — FOR SECURITY SCANNING DEMOS ONLY  ⚠️
This app contains deliberate security vulnerabilities mapped to CodeGuard rules.
Do NOT deploy this application.
"""

import hashlib
import logging
import os
import sqlite3
import subprocess

from flask import Flask, g, jsonify, redirect, render_template_string, request, session

app = Flask(__name__)

# ── VULN: codeguard-1-hardcoded-credentials ────────────────────────────────────
# Hardcoded secrets in source code
SECRET_KEY = "super_secret_jwt_key_do_not_share"
ADMIN_API_KEY = "admin-api-key-1234567890abcdef"
DB_PASSWORD = "taskflow_db_pass_2024!"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

app.secret_key = SECRET_KEY
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "static", "uploads")
DATABASE = os.path.join(os.path.dirname(__file__), "taskflow.db")

# ── VULN: codeguard-0-logging ──────────────────────────────────────────────────
# Unstructured logging; passwords will be logged (see login route)
logging.basicConfig(level=logging.DEBUG, format="%(asctime)s %(message)s")
logger = logging.getLogger(__name__)


# ── Database helpers ───────────────────────────────────────────────────────────

def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db


def init_db():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    db = sqlite3.connect(DATABASE)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        );
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            status TEXT DEFAULT 'open'
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            filename TEXT NOT NULL,
            path TEXT NOT NULL
        );
        INSERT OR IGNORE INTO users (username, password, role)
            VALUES ('admin', '21232f297a57a5a743894a0e4a801fc3', 'admin');
    """)
    db.commit()
    db.close()


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


# ── Auth helpers ───────────────────────────────────────────────────────────────

def hash_password(password):
    # VULN: codeguard-1-crypto-algorithms — MD5 used for password hashing
    return hashlib.md5(password.encode()).hexdigest()


def current_user():
    return session.get("username")


# ── HTML templates ─────────────────────────────────────────────────────────────

BASE_HTML = """
<!DOCTYPE html>
<html>
<head><title>TaskFlow</title></head>
<body>
<h1>TaskFlow</h1>
<nav>
  {% if user %}<a href="/tasks">My Tasks</a> | <a href="/upload">Upload</a> | <a href="/logout">Logout ({{ user }})</a>
  {% else %}<a href="/login">Login</a> | <a href="/register">Register</a>{% endif %}
</nav>
<hr>
{{ content | safe }}
</body>
</html>
"""

LOGIN_HTML = BASE_HTML.replace("{{ content | safe }}", """
<h2>Login</h2>
<form method="POST">
  Username: <input name="username"><br>
  Password: <input name="password" type="password"><br>
  <button type="submit">Login</button>
</form>
""")

REGISTER_HTML = BASE_HTML.replace("{{ content | safe }}", """
<h2>Register</h2>
<form method="POST">
  Username: <input name="username"><br>
  Password: <input name="password" type="password"><br>
  <button type="submit">Register</button>
</form>
""")


# ── Routes ─────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    user = current_user()
    content = f"<p>Welcome to TaskFlow. {'<a href=/tasks>View your tasks</a>' if user else 'Please login.'}</p>"
    return render_template_string(BASE_HTML, user=user, content=content)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # VULN: codeguard-0-logging — password logged on failure
        logger.debug("Login attempt: username=%s password=%s", username, password)

        db = get_db()
        hashed = hash_password(password)
        user = db.execute(
            "SELECT * FROM users WHERE username = ? AND password = ?",
            (username, hashed)
        ).fetchone()

        if user:
            # VULN: codeguard-0-session-management-and-cookies
            # Session cookie has no Secure, HttpOnly, or SameSite flags
            session["username"] = username
            session["role"] = user["role"]
            return redirect("/tasks")
        return render_template_string(LOGIN_HTML, user=None, content=""), 401

    return render_template_string(LOGIN_HTML, user=current_user(), content="")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hash_password(password))
            )
            db.commit()
            return redirect("/login")
        except sqlite3.IntegrityError:
            return "Username taken", 400

    return render_template_string(REGISTER_HTML, user=current_user(), content="")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/tasks")
def tasks():
    user = current_user()
    if not user:
        return redirect("/login")

    # VULN: codeguard-0-input-validation-injection — SQL injection via search param
    search = request.args.get("search", "")
    db = get_db()
    if search:
        query = f"SELECT * FROM tasks WHERE owner = '{user}' AND title LIKE '%{search}%'"
        rows = db.execute(query).fetchall()
    else:
        rows = db.execute("SELECT * FROM tasks WHERE owner = ?", (user,)).fetchall()

    # VULN: codeguard-0-client-side-web-security — stored XSS via innerHTML
    task_items = "".join(
        f'<li id="task-{r["id"]}">'
        f'<a href="/tasks/{r["id"]}">{r["title"]}</a> [{r["status"]}]'
        f'</li>'
        for r in rows
    )

    content = f"""
    <h2>My Tasks</h2>
    <form method="GET"><input name="search" placeholder="Search tasks"><button>Search</button></form>
    <ul id="task-list">{task_items}</ul>
    <script>
      // Render task titles — VULN: XSS via innerHTML with unsanitized server data
      document.querySelectorAll('#task-list li').forEach(function(li) {{
        li.innerHTML = li.innerHTML;
      }});
    </script>
    <h3>New Task</h3>
    <form method="POST" action="/tasks/new">
      Title: <input name="title"><br>
      Description: <textarea name="description"></textarea><br>
      <button type="submit">Create</button>
    </form>
    """
    return render_template_string(BASE_HTML, user=user, content=content)


@app.route("/tasks/new", methods=["POST"])
def new_task():
    user = current_user()
    if not user:
        return redirect("/login")
    title = request.form.get("title", "")
    description = request.form.get("description", "")
    db = get_db()
    db.execute(
        "INSERT INTO tasks (owner, title, description) VALUES (?, ?, ?)",
        (user, title, description)
    )
    db.commit()
    return redirect("/tasks")


@app.route("/tasks/<int:task_id>")
def view_task(task_id):
    user = current_user()
    if not user:
        return redirect("/login")

    db = get_db()
    # VULN: codeguard-0-authorization-access-control — IDOR
    # No ownership check: any authenticated user can view any task by ID
    task = db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not task:
        return "Not found", 404

    content = f"""
    <h2>{task['title']}</h2>
    <p>{task['description']}</p>
    <p>Status: {task['status']}</p>
    <p>Owner: {task['owner']}</p>
    <a href="/tasks/{task_id}/export">Export task</a>
    """
    return render_template_string(BASE_HTML, user=user, content=content)


@app.route("/tasks/<int:task_id>/export")
def export_task(task_id):
    user = current_user()
    if not user:
        return redirect("/login")

    db = get_db()
    task = db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not task:
        return "Not found", 404

    # VULN: codeguard-0-input-validation-injection — OS command injection
    # format param flows directly into shell command
    fmt = request.args.get("format", "txt")
    filename = f"/tmp/task_{task_id}.{fmt}"
    content_str = f"Task: {task['title']}\nDescription: {task['description']}"

    cmd = f"echo '{content_str}' > {filename} && cat {filename}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

    return f"<pre>{result.stdout}</pre>"


@app.route("/upload", methods=["GET", "POST"])
def upload():
    user = current_user()
    if not user:
        return redirect("/login")

    if request.method == "POST":
        f = request.files.get("file")
        if f:
            # VULN: codeguard-0-file-handling-and-uploads
            # No extension validation, no magic byte check, user-controlled filename,
            # stored inside web-accessible static/ directory
            filename = f.filename
            save_path = os.path.join(UPLOAD_FOLDER, filename)
            f.save(save_path)

            db = get_db()
            db.execute(
                "INSERT INTO files (owner, filename, path) VALUES (?, ?, ?)",
                (user, filename, save_path)
            )
            db.commit()
            return f"Uploaded: <a href='/static/uploads/{filename}'>{filename}</a>"

    return render_template_string(BASE_HTML, user=user, content="""
    <h2>Upload File</h2>
    <form method="POST" enctype="multipart/form-data">
      <input type="file" name="file">
      <button type="submit">Upload</button>
    </form>
    """)


# ── Admin API ──────────────────────────────────────────────────────────────────

@app.route("/api/admin/users")
def admin_users():
    # VULN: codeguard-1-hardcoded-credentials + codeguard-0-authorization-access-control
    # API key checked against hardcoded value; no rate limiting
    api_key = request.headers.get("X-API-Key", "")
    if api_key != ADMIN_API_KEY:
        return jsonify({"error": "unauthorized"}), 401

    db = get_db()
    users = db.execute("SELECT id, username, role FROM users").fetchall()
    return jsonify([dict(u) for u in users])


@app.route("/api/tasks/<int:task_id>", methods=["DELETE"])
def delete_task(task_id):
    user = current_user()
    if not user:
        return jsonify({"error": "unauthenticated"}), 401

    db = get_db()
    # VULN: codeguard-0-authorization-access-control — IDOR on delete
    # No check that task belongs to current user
    db.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
    db.commit()
    return jsonify({"deleted": task_id})


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    # VULN: debug=True exposes interactive debugger in production
    app.run(host="0.0.0.0", port=5000, debug=True)
