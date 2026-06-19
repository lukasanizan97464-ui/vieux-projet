from flask import Flask, request, render_template, redirect, url_for, session, flash, g
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime, timedelta
import secrets
import os

# ---------- Configuration ----------
DB_PATH = "antibrute.db"
APP_SECRET = os.environ.get("FLASK_SECRET", "change_this_secret_key")
LOCK_DURATION = timedelta(minutes=15)   # durée de blocage après échec -> ajuster
FAIL_THRESHOLD = 5                      # nombre d'échecs avant blocage
RESET_TOKEN_EXPIRY = timedelta(hours=1)

# ---------- App init ----------
app = Flask(__name__)
app.secret_key = APP_SECRET
limiter = Limiter(app=app, key_func=get_remote_address)

# ---------- DB helpers ----------
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop('db', None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    cur = db.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        locked_until TIMESTAMP NULL
    );
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY,
        username TEXT,
        ip TEXT,
        timestamp TIMESTAMP NOT NULL,
        success INTEGER NOT NULL,
        reason TEXT
    );
    CREATE TABLE IF NOT EXISTS reset_tokens (
        token TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        created_at TIMESTAMP NOT NULL,
        used INTEGER DEFAULT 0
    );
    """)
    db.commit()

    # Seed basic users if not present
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        users = [
            ("admin", generate_password_hash("SuperMotDePasse2025!"), 1),
            ("john", generate_password_hash("Password123!"), 0),
            ("alice", generate_password_hash("AlicePass@42"), 0),
            ("Nicolas", generate_password_hash("NicoSecure#2024"), 1),  # <-- virgule ajoutée ici
            ("Lukas", generate_password_hash("Lukas97464@"), 1)
        ]
        cur.executemany("INSERT INTO users (username, password_hash, is_admin) VALUES (?,?,?)", users)
        db.commit()

# ---------- Utility functions ----------
def record_login_attempt(username, ip, success, reason=None):
    db = get_db()
    db.execute(
        "INSERT INTO login_attempts (username, ip, timestamp, success, reason) VALUES (?, ?, ?, ?, ?)",
        (username, ip, datetime.utcnow(), 1 if success else 0, reason)
    )
    db.commit()

def failed_attempts_recent(username, window_minutes=15):
    db = get_db()
    since = datetime.utcnow() - timedelta(minutes=window_minutes)
    cur = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND success = 0 AND timestamp >= ?",
        (username, since)
    )
    return cur.fetchone()[0]

def lock_account(username):
    db = get_db()
    until = datetime.utcnow() + LOCK_DURATION
    db.execute("UPDATE users SET locked_until = ? WHERE username = ?", (until, username))
    db.commit()

def unlock_expired_accounts():
    db = get_db()
    now = datetime.utcnow()
    db.execute("UPDATE users SET locked_until = NULL WHERE locked_until IS NOT NULL AND locked_until <= ?", (now,))
    db.commit()

def is_account_locked(username):
    db = get_db()
    cur = db.execute("SELECT locked_until FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    if not row:
        return False, None
    lu = row["locked_until"]
    if lu is None:
        return False, None
    # locked_until stored as text; compare
    if isinstance(lu, str):
        lu = datetime.fromisoformat(lu)
    if lu > datetime.utcnow():
        return True, lu
    return False, None

def generate_reset_token(username):
    token = secrets.token_urlsafe(32)
    db = get_db()
    db.execute("INSERT INTO reset_tokens (token, username, created_at, used) VALUES (?, ?, ?, 0)",
               (token, username, datetime.utcnow()))
    db.commit()
    return token

def validate_reset_token(token):
    db = get_db()
    cur = db.execute("SELECT token, username, created_at, used FROM reset_tokens WHERE token = ?", (token,))
    row = cur.fetchone()
    if not row:
        return None
    if row["used"]:
        return None
    created = row["created_at"]
    if isinstance(created, str):
        created = datetime.fromisoformat(created)
    if datetime.utcnow() - created > RESET_TOKEN_EXPIRY:
        return None
    return row["username"]

def mark_token_used(token):
    db = get_db()
    db.execute("UPDATE reset_tokens SET used = 1 WHERE token = ?", (token,))
    db.commit()

# ---------- Routes ----------
@app.before_request
def before():
    init_db()
    unlock_expired_accounts()

@app.route("/", methods=["GET"])
def index():
    if session.get("user"):
        return redirect(url_for("welcome"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", error_message="Trop de tentatives depuis votre IP, réessayez dans 1 minute.")
def login():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = request.remote_addr or "unknown"

        # Check if user exists
        db = get_db()
        cur = db.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
        row = cur.fetchone()
        if row is None:
            # Generic message to avoid user enumeration
            record_login_attempt(username, ip, False, "no_user")
            message = "Nom d'utilisateur ou mot de passe incorrect."
            return render_template("login.html", message=message)

        # Check locked
        locked, until = is_account_locked(username)
        if locked:
            record_login_attempt(username, ip, False, "locked")
            # Show locked page with remaining time
            return redirect(url_for("locked"))

        # Verify password
        if check_password_hash(row["password_hash"], password):
            session["user"] = username
            record_login_attempt(username, ip, True, None)
            return redirect(url_for("welcome"))
        else:
            record_login_attempt(username, ip, False, "wrong_password")

            # Count recent failures and lock if over threshold
            fails = failed_attempts_recent(username, window_minutes=int(LOCK_DURATION.total_seconds()//60))
            if fails >= FAIL_THRESHOLD:
                lock_account(username)
                message = "Trop de tentatives. Votre compte a été temporairement bloqué."
                return redirect(url_for("locked"))
            else:
                message = "Nom d'utilisateur ou mot de passe incorrect."

    return render_template("login.html", message=message)

@app.route("/welcome")
def welcome():
    if not session.get("user"):
        return redirect(url_for("login"))
    return render_template("welcome.html", user=session.get("user"))

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))

@app.route("/locked")
def locked():
    username = request.args.get("username") or session.get("user")
    if username:
        db = get_db()
        cur = db.execute("SELECT locked_until FROM users WHERE username = ?", (username,))
        row = cur.fetchone()
        locked_until = row["locked_until"] if row else None
    else:
        locked_until = None
    # compute remaining
    remaining = None
    if locked_until:
        if isinstance(locked_until, str):
            locked_until = datetime.fromisoformat(locked_until)
        delta = locked_until - datetime.utcnow()
        if delta.total_seconds() > 0:
            remaining = str(delta).split(".")[0]
        else:
            remaining = "0:00:00"
    return render_template("locked.html", remaining=remaining)

@app.route("/logs")
def logs():
    # Admin-only
    if session.get("user") != "admin":
        flash("Accès réservé aux administrateurs.")
        return redirect(url_for("login"))

    db = get_db()
    # Latest 200 attempts
    cur = db.execute("SELECT timestamp, ip, username, success, reason FROM login_attempts ORDER BY timestamp DESC LIMIT 200")
    attempts = cur.fetchall()
    return render_template("logs.html", logs=attempts)

# Forgot password (request)
@app.route("/forgot", methods=["GET", "POST"])
@limiter.limit("3 per hour", error_message="Trop de demandes de reset, réessayez plus tard.")
def forgot():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        db = get_db()
        cur = db.execute("SELECT username FROM users WHERE username = ?", (username,))
        row = cur.fetchone()
        if row:
            token = generate_reset_token(username)
            # Ici on simule l'envoi d'email : affiche token à l'écran dans un environnement de dev.
            # En production : envoie un email contenant l'URL /reset/<token>
            reset_url = url_for('reset_password', token=token, _external=True)
            message = f"Un email de réinitialisation a été envoyé (simulé). URL : {reset_url}"
        else:
            # message générique
            message = "Si le nom d'utilisateur existe, un email a été envoyé."
    return render_template("forgot.html", message=message)

# Reset password
@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token):
    username = validate_reset_token(token)
    if not username:
        flash("Token invalide ou expiré.")
        return redirect(url_for("login"))

    if request.method == "POST":
        newpw = request.form.get("password", "")
        if len(newpw) < 8:
            flash("Le mot de passe doit contenir au moins 8 caractères.")
            return render_template("reset.html", token=token)
        db = get_db()
        db.execute("UPDATE users SET password_hash = ? WHERE username = ?", (generate_password_hash(newpw), username))
        mark_token_used(token)
        db.commit()
        flash("Mot de passe réinitialisé. Vous pouvez vous connecter.")
        return redirect(url_for("login"))

    return render_template("reset.html", token=token)

# Small admin-only utility: unlock user (POST)
@app.route("/admin/unlock", methods=["POST"])
def admin_unlock():
    if session.get("user") != "admin":
        flash("Accès réservé aux administrateurs.")
        return redirect(url_for("login"))
    username = request.form.get("username")
    db = get_db()
    db.execute("UPDATE users SET locked_until = NULL WHERE username = ?", (username,))
    db.commit()
    flash(f"Compte {username} débloqué.")
    return redirect(url_for("logs"))

# ---------- Run ----------
if __name__ == "__main__":
    # Create DB if missing
    if not os.path.exists(DB_PATH):
        with app.app_context():
            init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
