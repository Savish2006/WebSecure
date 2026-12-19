import os
from pathlib import Path

from flask import Flask

from .config import Config
from .db import DatabaseUnavailable, init_app as init_db
from .security import csrf_protect, csrf_token


def create_app(test_config=None):
    instance_path = (test_config or {}).get("INSTANCE_PATH") or getattr(Config, "INSTANCE_PATH", None)
    flask_options = {"instance_relative_config": True}
    if instance_path:
        flask_options["instance_path"] = str(instance_path)
    app = Flask(__name__, **flask_options)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.config.setdefault("DATABASE_PATH", str(Path(app.instance_path) / "websecure.sqlite3"))

    static_root = Path(app.static_folder).resolve()

    def asset_version(filename):
        """Return a file modification token so browsers request changed assets."""
        asset_path = (static_root / filename).resolve()
        try:
            asset_path.relative_to(static_root)
            return format(asset_path.stat().st_mtime_ns, "x")
        except (OSError, ValueError):
            return "missing"

    app.jinja_env.globals["asset_version"] = asset_version
    app.jinja_env.globals["csrf_token"] = csrf_token
    init_db(app)
    app.before_request(csrf_protect)

    from .auth import bp as auth_bp
    from .main import bp as main_bp
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp, url_prefix="/auth")

    @app.errorhandler(404)
    def not_found(_error):
        from flask import render_template
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def server_error(_error):
        from flask import render_template
        return render_template("errors/500.html"), 500

    @app.errorhandler(DatabaseUnavailable)
    def database_unavailable(error):
        app.logger.warning("Database unavailable: %s", str(error))
        return ("The WebSecure database is temporarily unavailable. Check server-side "
                f"database configuration and ensure the SQL migration has been applied. {error}"), 503

    return app

