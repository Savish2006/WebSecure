import hmac
import secrets
from functools import wraps

from flask import abort, flash, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db


def hash_password(password):
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash, password):
    return check_password_hash(password_hash, password)


def csrf_token():
    token = session.get("csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def csrf_protect():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf_token", "")
        if not expected or not hmac.compare_digest(submitted, expected):
            abort(400, description="The form security token is missing or expired. Please reload and try again.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if user_id is None:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("auth.login"))
        if not isinstance(user_id, int) or isinstance(user_id, bool):
            session.clear()
            flash("Your session has expired. Please sign in again.", "info")
            return redirect(url_for("auth.login"))
        user = get_db().execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None:
            session.clear()
            flash("Your session has expired. Please sign in again.", "info")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped

