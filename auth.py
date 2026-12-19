import re
import secrets
import sqlite3

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from .db import DatabaseIntegrityError, get_db, set_db_login_email
from .security import hash_password, verify_password

bp = Blueprint("auth", __name__)
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


@bp.route("/register", methods=("GET", "POST"))
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        errors = []
        if not name or len(name) > 80:
            errors.append("Name is required and must be 80 characters or fewer.")
        if not EMAIL_RE.match(email) or len(email) > 254:
            errors.append("Enter a valid email address.")
        if len(password) < 10 or len(password) > 256:
            errors.append("Password must be between 10 and 256 characters.")
        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("auth/register.html", name=name, email=email), 400
        db = get_db()
        # PostgreSQL applies SELECT RLS to the INSERT ... RETURNING id used
        # to establish the new Flask session. Permit that row's email only.
        set_db_login_email(db, email)
        try:
            cursor = db.execute("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                                (name, email, hash_password(password)))
            db.commit()
        except (sqlite3.IntegrityError, DatabaseIntegrityError) as exc:
            db.rollback()
            if "UNIQUE constraint failed" in str(exc):
                flash("An account with that email already exists.", "error")
                return render_template("auth/register.html", name=name, email=email), 409
            raise
        session.clear()
        session["user_id"] = cursor.lastrowid
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True
        flash("Your account is ready. Welcome to WebSecure AI.", "success")
        return redirect(url_for("main.dashboard"))
    return render_template("auth/register.html", name="", email="")


@bp.route("/login", methods=("GET", "POST"))
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        db = get_db()
        set_db_login_email(db, email)
        user = db.execute("SELECT * FROM users WHERE lower(email) = ?", (email,)).fetchone()
        if user is None or not verify_password(user["password_hash"], password):
            flash("Email or password is incorrect.", "error")
            return render_template("auth/login.html", email=email), 401
        session.clear()
        session["user_id"] = user["id"]
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True
        flash("Welcome back.", "success")
        return redirect(url_for("main.dashboard"))
    return render_template("auth/login.html", email="")


@bp.post("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))

