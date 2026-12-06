import os, sqlite3
from flask import Flask, request, redirect, url_for, flash, render_template_string
from flask_login import (LoginManager, UserMixin, login_user, login_required,
                         current_user, logout_user)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "change-this-secret"
UPLOAD_DIR = os.path.join(app.static_folder, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
ALLOWED_EXT = {"jpg", "jpeg", "png"}
ALLOWED_MIME = {"image/jpeg", "image/png"}
DB = "profiles.db"

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

with db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        display_name TEXT,
        image_filename TEXT)""")

login_manager = LoginManager(app)
login_manager.login_view = "login"

class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.display_name = row["display_name"] or row["username"]
        self.image_filename = row["image_filename"]

@login_manager.user_loader
def load_user(user_id):
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return User(row) if row else None

AUTH_PAGE = """
<h2>{{ title }}</h2>
{% with msgs = get_flashed_messages() %}{% for m in msgs %}<p><b>{{ m }}</b></p>{% endfor %}{% endwith %}
<form method="post">
  <input name="username" placeholder="Username" required>
  <input name="password" type="password" placeholder="Password" required>
  <button>{{ title }}</button>
</form>
<p><a href="{{ url_for('register') if title == 'Login' else url_for('login') }}">
{{ 'Create an account' if title == 'Login' else 'Back to login' }}</a></p>
"""

DASHBOARD = """
<h2>Dashboard</h2>
{% with msgs = get_flashed_messages() %}{% for m in msgs %}<p style="color:green"><b>{{ m }}</b></p>{% endfor %}{% endwith %}
<h3>{{ user.display_name }}</h3>
{% if user.image_filename %}
  <img src="{{ url_for('static', filename='uploads/' + user.image_filename) }}" width="150">
{% else %}<p>No profile picture yet.</p>{% endif %}
<h4>Update profile</h4>
<form method="post" action="{{ url_for('update_profile') }}" enctype="multipart/form-data">
  <input name="display_name" value="{{ user.display_name }}" required>
  <input type="file" name="image" accept=".jpg,.jpeg,.png">
  <button>Save</button>
</form>
<p><a href="{{ url_for('logout') }}">Logout</a></p>
"""

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        try:
            with db() as c:
                c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                          (request.form["username"], generate_password_hash(request.form["password"])))
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already taken.")
    return render_template_string(AUTH_PAGE, title="Register")

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        with db() as c:
            row = c.execute("SELECT * FROM users WHERE username = ?",
                            (request.form["username"],)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form["password"]):
            login_user(User(row))
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.")
    return render_template_string(AUTH_PAGE, title="Login")

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template_string(DASHBOARD, user=current_user)

@app.route("/profile", methods=["POST"])
@login_required
def update_profile():
    name = request.form["display_name"].strip()
    file = request.files.get("image")
    filename = current_user.image_filename

    if file and file.filename:
        ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
        if ext not in ALLOWED_EXT or file.mimetype not in ALLOWED_MIME:
            flash("Only .jpg, .jpeg, and .png images are allowed.")
            return redirect(url_for("dashboard"))
        filename = f"{current_user.id}_{secure_filename(file.filename)}"
        file.save(os.path.join(UPLOAD_DIR, filename))

    with db() as c:   # only the logged-in user's own row can be changed
        c.execute("UPDATE users SET display_name = ?, image_filename = ? WHERE id = ?",
                  (name, filename, current_user.id))
    flash("Profile updated successfully!")
    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)