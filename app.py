"""Online Address Book Management System (OABMS) - prototype.

Implements SRS sections 3.2.1 - 3.2.4 (authentication, contact management,
group management, search/filter/sort). Import/Export (3.2.5) and
Administration (3.2.6) are intentionally left for the next iteration.
"""
import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("OABMS_SECRET", "dev-only-change-me")
app.config["DATABASE"] = os.environ.get("OABMS_DB", os.path.join(BASE_DIR, "oabms.db"))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

EMAIL_RE = re.compile(r"^[^@\s]+@(?:[^@\s.]+\.)+[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s\-()]*$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    UNIQUE (user_id, name COLLATE NOCASE)
);
CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    phone TEXT,
    phone_key TEXT,
    email TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_contacts_user_name ON contacts(user_id, name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_contacts_user_phone ON contacts(user_id, phone_key);
CREATE INDEX IF NOT EXISTS idx_contacts_user_email ON contacts(user_id, email COLLATE NOCASE);
"""


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(app.config["DATABASE"])
    db.executescript(SCHEMA)
    db.commit()
    db.close()


# ---------------------------------------------------------------- security
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_post():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Your form expired. Go back, reload the page and try again.")


@app.before_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid:
        row = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if row and row["is_active"]:
            g.user = row
        else:
            session.pop("uid", None)  # deleted or deactivated mid-session


def login_required(view):
    """3.2.1.3 Access control: address book only for logged-in users."""
    @wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            flash("Log in to open your address book.", "error")
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapped


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def http_error(err):
    return render_template("error.html", err=err), err.code


# ---------------------------------------------------------------- helpers
def clean_phone_key(phone):
    """Digits only; for long numbers keep the last 10 so +91 98300 12345 == 9830012345."""
    digits = re.sub(r"\D", "", phone or "")
    return digits[-10:] if len(digits) > 10 else digits


def validate_contact(form, user_id, contact_id=None):
    """3.2.2.1.1 required fields, 3.2.2.1.2 formats, 3.2.2.1.3 duplicates."""
    errors = {}
    name = form.get("name", "").strip()
    phone = form.get("phone", "").strip()
    email = form.get("email", "").strip()
    group_raw = form.get("group_id", "").strip()

    if not name:
        errors["name"] = "Enter a name."
    elif len(name) > 100:
        errors["name"] = "Name must be 100 characters or fewer."
    if not phone and not email:
        errors["phone"] = "Enter a phone number or an email address."
    if phone and not PHONE_RE.match(phone):
        errors["phone"] = "Use digits only, with an optional leading + (for example +91 98300 12345)."
    elif phone and not 7 <= len(re.sub(r"\D", "", phone)) <= 15:
        errors["phone"] = "A phone number has 7 to 15 digits."
    elif phone and len(phone) > 25:
        errors["phone"] = "Phone number is too long."
    if email and len(email) > 254:
        errors["email"] = "Email must be 254 characters or fewer."
    elif email and not EMAIL_RE.match(email):
        errors["email"] = "Enter an email like name@example.com."

    group_id = None
    if group_raw:
        grp = get_db().execute("SELECT id FROM groups WHERE id = ? AND user_id = ?",
                               (group_raw, user_id)).fetchone()
        if grp:
            group_id = grp["id"]
        else:
            errors["group_id"] = "That group does not exist."

    if not errors:
        db = get_db()
        pkey = clean_phone_key(phone)
        dup = db.execute(
            """SELECT id, name FROM contacts WHERE user_id = ? AND id IS NOT ?
               AND ((? != '' AND phone_key = ?) OR (? != '' AND lower(email) = lower(?)))""",
            (user_id, contact_id, pkey, pkey, email, email)).fetchone()
        if dup:
            errors["duplicate"] = f"This looks like a duplicate of “{dup['name']}” (same phone or email)."

    data = {"name": name, "phone": phone, "email": email, "group_id": group_id,
            "phone_key": clean_phone_key(phone)}
    return data, errors


def owned_contact(contact_id):
    """3.2.2.5 Contact security: 404 if missing, 403 if someone else's."""
    row = get_db().execute("SELECT * FROM contacts WHERE id = ?", (contact_id,)).fetchone()
    if row is None:
        abort(404, "Contact not found.")
    if row["user_id"] != g.user["id"]:
        abort(403, "You do not have access to this contact.")
    return row


def owned_group(group_id):
    row = get_db().execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
    if row is None:
        abort(404, "Group not found.")
    if row["user_id"] != g.user["id"]:
        abort(403, "You do not have access to this group.")
    return row


def user_groups():
    return get_db().execute(
        """SELECT g.id, g.name, COUNT(c.id) AS n FROM groups g
           LEFT JOIN contacts c ON c.group_id = g.id
           WHERE g.user_id = ? GROUP BY g.id ORDER BY g.name COLLATE NOCASE""",
        (g.user["id"],)).fetchall()


# ---------------------------------------------------------------- 3.2.1 auth
@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("contacts"))
    errors, form = {}, {}
    if request.method == "POST":
        form = request.form
        name = form.get("name", "").strip()
        email = form.get("email", "").strip().lower()
        pw, pw2 = form.get("password", ""), form.get("confirm", "")
        if not name:
            errors["name"] = "Enter your name."
        elif len(name) > 100:
            errors["name"] = "Name must be 100 characters or fewer."
        if len(email) > 254:
            errors["email"] = "Email must be 254 characters or fewer."
        elif not EMAIL_RE.match(email):
            errors["email"] = "Enter a valid email like name@example.com."
        if len(pw) < 8:
            errors["password"] = "Use at least 8 characters."
        elif pw != pw2:
            errors["confirm"] = "The passwords do not match."
        if "email" not in errors and get_db().execute(
                "SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            errors["email"] = "An account with this email already exists."
        if not errors:
            db = get_db()
            try:
                db.execute("INSERT INTO users (name, email, password_hash) VALUES (?,?,?)",
                           (name, email, generate_password_hash(pw)))
                db.commit()
                flash("Account created. Log in to start your address book.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                errors["email"] = "An account with this email already exists."
    return render_template("register.html", errors=errors, form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("contacts"))
    error, email = None, ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], pw):
            error = "Incorrect email or password."
        elif not user["is_active"]:
            error = "This account is deactivated. Contact the administrator."
        else:
            session.clear()
            session["uid"] = user["id"]
            nxt = request.args.get("next", "").strip()
            safe_next = (nxt.startswith("/") and not nxt.startswith("//")
                         and not nxt.startswith("/\\"))
            return redirect(nxt if safe_next else url_for("contacts"))
    return render_template("login.html", error=error, email=email)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You are logged out.", "ok")
    return redirect(url_for("login"))


# ---------------------------------------------------------------- 3.2.4 search
@app.route("/")
@login_required
def contacts():
    q = request.args.get("q", "").strip()
    group = request.args.get("group", "")
    sort = request.args.get("sort", "az")
    sql = ["""SELECT c.*, g.name AS group_name FROM contacts c
              LEFT JOIN groups g ON g.id = c.group_id WHERE c.user_id = ?"""]
    args = [g.user["id"]]
    if q:  # 3.2.4.1 partial match on name, phone or email
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        qkey = clean_phone_key(q)
        cond = "(c.name LIKE ? ESCAPE '\\' OR c.email LIKE ? ESCAPE '\\' OR c.phone LIKE ? ESCAPE '\\'"
        args += [like, like, like]
        if qkey:
            cond += " OR c.phone_key LIKE ?"
            args.append(f"%{qkey}%")
        sql.append("AND " + cond + ")")
    if group == "none":  # 3.2.4.2 filter by group
        sql.append("AND c.group_id IS NULL")
    elif group.isdigit():
        sql.append("AND c.group_id = ?")
        args.append(int(group))
    sql.append("ORDER BY c.name COLLATE NOCASE " + ("DESC" if sort == "za" else "ASC"))
    rows = get_db().execute(" ".join(sql), args).fetchall()
    total = get_db().execute("SELECT COUNT(*) FROM contacts WHERE user_id = ?",
                             (g.user["id"],)).fetchone()[0]
    ungrouped = get_db().execute(
        "SELECT COUNT(*) FROM contacts WHERE user_id = ? AND group_id IS NULL",
        (g.user["id"],)).fetchone()[0]
    return render_template("contacts.html", rows=rows, q=q, group=group, sort=sort,
                           groups=user_groups(), total=total, ungrouped=ungrouped)


# ---------------------------------------------------------------- 3.2.2 contacts
@app.route("/contacts/new", methods=["GET", "POST"])
@login_required
def contact_new():
    errors, form = {}, {"group_id": request.args.get("group", "")}
    if request.method == "POST":
        form = request.form
        data, errors = validate_contact(form, g.user["id"])
        if not errors:
            db = get_db()
            cur = db.execute(
                "INSERT INTO contacts (user_id, group_id, name, phone, phone_key, email) VALUES (?,?,?,?,?,?)",
                (g.user["id"], data["group_id"], data["name"], data["phone"],
                 data["phone_key"], data["email"]))
            db.commit()
            flash(f"Added {data['name']}.", "ok")
            return redirect(url_for("contact_view", cid=cur.lastrowid))
    return render_template("contact_form.html", errors=errors, form=form,
                           groups=user_groups(), editing=False)


@app.route("/contacts/<int:cid>")
@login_required
def contact_view(cid):
    c = owned_contact(cid)
    grp = None
    if c["group_id"]:
        grp = get_db().execute("SELECT name FROM groups WHERE id = ?", (c["group_id"],)).fetchone()
    return render_template("contact_view.html", c=c, group_name=grp["name"] if grp else None,
                           groups=user_groups())


@app.route("/contacts/<int:cid>/edit", methods=["GET", "POST"])
@login_required
def contact_edit(cid):
    c = owned_contact(cid)
    errors, form = {}, dict(c)
    if request.method == "POST":
        form = request.form
        data, errors = validate_contact(form, g.user["id"], contact_id=cid)
        if not errors:
            db = get_db()
            db.execute("""UPDATE contacts SET name=?, phone=?, phone_key=?, email=?, group_id=?
                          WHERE id=? AND user_id=?""",
                       (data["name"], data["phone"], data["phone_key"], data["email"],
                        data["group_id"], cid, g.user["id"]))
            db.commit()
            flash("Contact updated.", "ok")
            return redirect(url_for("contact_view", cid=cid))
    return render_template("contact_form.html", errors=errors, form=form,
                           groups=user_groups(), editing=True, c=c)


@app.route("/contacts/<int:cid>/delete", methods=["GET", "POST"])
@login_required
def contact_delete(cid):
    c = owned_contact(cid)
    if request.method == "POST":
        if request.form.get("confirm_delete") == "yes":
            db = get_db()
            db.execute("DELETE FROM contacts WHERE id = ? AND user_id = ?", (cid, g.user["id"]))
            db.commit()
            flash(f"Deleted {c['name']}.", "ok")
            return redirect(url_for("contacts"))
        flash("Delete cancelled. Nothing was removed.", "ok")
        return redirect(url_for("contact_view", cid=cid))
    return render_template("confirm.html", title=f"Delete {c['name']}?",
                           body="This contact will be removed permanently.",
                           action=url_for("contact_delete", cid=cid),
                           confirm_label="Delete contact", danger=True)


# ---------------------------------------------------------------- 3.2.3 groups
@app.route("/groups", methods=["GET", "POST"])
@login_required
def groups():
    error = None
    if request.method == "POST":  # create
        name = request.form.get("name", "").strip()
        if not name:
            error = "Enter a group name."
        elif len(name) > 50:
            error = "Group name must be 50 characters or fewer."
        else:
            db = get_db()
            try:
                db.execute("INSERT INTO groups (user_id, name) VALUES (?,?)", (g.user["id"], name))
                db.commit()
                flash(f"Group “{name}” created.", "ok")
                return redirect(url_for("groups"))
            except sqlite3.IntegrityError:
                error = f"You already have a group named “{name}”."
    return render_template("groups.html", groups=user_groups(), error=error)


@app.route("/groups/<int:gid>/rename", methods=["POST"])
@login_required
def group_rename(gid):
    owned_group(gid)
    name = request.form.get("name", "").strip()
    if not name or len(name) > 50:
        flash("Enter a group name of 1 to 50 characters.", "error")
    else:
        db = get_db()
        try:
            db.execute("UPDATE groups SET name = ? WHERE id = ? AND user_id = ?",
                       (name, gid, g.user["id"]))
            db.commit()
            flash("Group renamed.", "ok")
        except sqlite3.IntegrityError:
            flash(f"You already have a group named “{name}”.", "error")
    return redirect(url_for("groups"))


@app.route("/groups/<int:gid>/delete", methods=["GET", "POST"])
@login_required
def group_delete(gid):
    grp = owned_group(gid)
    if request.method == "POST":
        if request.form.get("confirm_delete") == "yes":
            db = get_db()
            # 3.2.3.2.1: contacts are kept and become ungrouped (ON DELETE SET NULL)
            db.execute("DELETE FROM groups WHERE id = ? AND user_id = ?", (gid, g.user["id"]))
            db.commit()
            flash(f"Group “{grp['name']}” deleted. Its contacts are now ungrouped.", "ok")
        else:
            flash("Delete cancelled. Nothing was removed.", "ok")
        return redirect(url_for("groups"))
    return render_template("confirm.html", title=f"Delete group “{grp['name']}”?",
                           body="The contacts in this group are kept and become ungrouped.",
                           action=url_for("group_delete", gid=gid),
                           confirm_label="Delete group", danger=True)


@app.route("/contacts/<int:cid>/assign", methods=["POST"])
@login_required
def contact_assign(cid):
    owned_contact(cid)
    raw = request.form.get("group_id", "")
    gid = None
    if raw:
        gid = owned_group(int(raw))["id"] if raw.isdigit() else abort(404, "Group not found.")
    db = get_db()
    db.execute("UPDATE contacts SET group_id = ? WHERE id = ? AND user_id = ?",
               (gid, cid, g.user["id"]))
    db.commit()
    flash("Group updated.", "ok")
    return redirect(url_for("contact_view", cid=cid))


init_db()

if __name__ == "__main__":
    app.run(debug=True, port=5000)
