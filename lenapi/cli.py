"""Command line interface for lenApi projects."""

import argparse
import ast
import csv
import hashlib
from importlib import import_module
from importlib.util import find_spec
import logging
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
from . import __version__
from .logging import logger
from .project import project_namespace, project_object_name


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8009
DEFAULT_APP = "main:app"


PROJECT_FILES = {
    "__init__.py": "",
    ".gitignore": "__pycache__/\n.pytest_cache/\n*.py[cod]\n.env\nlenapi.db\nmedia/\nprivate_media/\n.venv/\nbuild/\ndist/\n*.egg-info/\n",
    "settings.py": '''"""Project settings for lenApp."""

import os
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
PROJECT_NAME = "__LENAPI_PROJECT_NAME__"
PROJECT_NAMESPACE = "__LENAPI_PROJECT_NAMESPACE__"
API_TITLE = "lenApp"
API_VERSION = "0.1.0"
DEBUG = True  # Development traceback logging; set False before production.
DOCS_URL = "/docs/"
REDOC_URL = "/redoc/"  # Set to None to disable ReDoc.
OPENAPI_URL = "/openapi.json"
SAFE_GUARD_DOCS_URL = False  # Set True to require an admin login for docs and OpenAPI.
DOCS_SESSION_LIFETIME_SECONDS = 3600
DOCS_COOKIE_SECURE = None  # None follows the ASGI HTTPS scheme; set True behind a TLS proxy.
DOCS_LOGIN_MAX_ATTEMPTS = 5  # Failed docs sign-ins allowed per client IP in the time window.
DOCS_LOGIN_WINDOW_SECONDS = 300
ADMIN_ENABLED = False  # Set True to enable the private model admin at ADMIN_URL.
ADMIN_URL = "/admin/"
ADMIN_SESSION_LIFETIME_SECONDS = 3600
ADMIN_COOKIE_SECURE = None
ADMIN_MONITORING_ENABLED = False  # Requires ADMIN_ENABLED = True; install lenapi[monitoring].
# Limit incoming request bodies to 10 MiB; set to None to disable.
MAX_REQUEST_BODY_SIZE = 10 * 1024 * 1024
# Maximum time allowed to receive an incoming body; set to None to disable.
REQUEST_BODY_TIMEOUT_SECONDS = 30
# Shared storage for IP flags, sessions, opaque tokens, and HMAC replay checks.
# Choose "database" (requires migration), "redis", or "memory" (development only).
# Database mode uses the selected SQL database or MongoDB backend.
SECURITY_STORAGE = "database"
REDIS_URL = "redis://127.0.0.1:6379/0"
CACHE_BACKEND = "memory"  # "memory", "database", or "redis".
# Optional fixed-window request quotas. Scopes: "ip", "anonymous", "authenticated".
THROTTLE_RATES = {}  # Example: {"anonymous": "60/minute", "authenticated": "300/minute"}
# run uses these values; blank HOST falls back to 127.0.0.1.
HOST = ""
PORT = 8009
WEBSOCKET_ALLOWED_ORIGINS = []
DATABASE_TYPE = "sqlite"  # "sqlite", "mysql", "postgresql", or "mongodb".
DATABASE_URL = f"sqlite:///{BASE_DIR / 'lenapi.db'}"
# SQL connections close when a request/session returns them to the pool by default.
# Set a positive age to reuse them; expired connections are recycled on checkout.
DATABASE_CONN_MAX_AGE = 0  # seconds; 0 closes a connection when it returns to the pool.
DATABASE_POOL_SIZE = 5  # Maximum retained/check-out pool slots per sync or async engine.
DATABASE_MAX_OVERFLOW = 0  # Extra simultaneous connections beyond DATABASE_POOL_SIZE.
DATABASE_POOL_TIMEOUT = 30  # Seconds to wait for a pool slot before raising an error.
# Optional when DATABASE_URL already contains a MongoDB database path.
MONGODB_DATABASE = os.getenv("MONGODB_DATABASE", "")
ACTIVATE_ASYNC = True  # Async access uses the same database and URL as sync access.
MEDIA_ROOT = BASE_DIR / "media"
MEDIA_URL = "/"
# Files here are never exposed by the public media route.
PRIVATE_MEDIA_ROOT = BASE_DIR / "private_media"
# Choose one primary method: "jwt", "api_key", "basic_login", "opaque_bearer", or "session".
# Session can also be added to selected routes; add HMAC/OIDC with Depends(...).
AUTHENTICATION = "jwt"
ALLOW_MULTIPLE_SESSIONS = True  # Set False to replace older JWT/session logins per user.
BASIC_AUTH_FIELD = "username"  # Basic login field on User: username, email, phone, etc.
API_KEY = "__LENAPI_GENERATED_API_KEY__"
# Optional Google OpenID Connect settings. Leave blank to disable Google login.
# Developers may set values here or load them from their preferred env manager.
GOOGLE_CLIENT_ID = ""
GOOGLE_CLIENT_SECRET = ""
GOOGLE_REDIRECT_URI = ""
GOOGLE_COOKIE_SECURE = urlparse(GOOGLE_REDIRECT_URI).scheme == "https"
GITHUB_CLIENT_ID = ""
GITHUB_CLIENT_SECRET = ""
GITHUB_REDIRECT_URI = ""
GITHUB_COOKIE_SECURE = urlparse(GITHUB_REDIRECT_URI).scheme == "https"
LINKEDIN_CLIENT_ID = ""
LINKEDIN_CLIENT_SECRET = ""
LINKEDIN_REDIRECT_URI = ""
LINKEDIN_COOKIE_SECURE = urlparse(LINKEDIN_REDIRECT_URI).scheme == "https"
# Exact browser origins allowed to start social login; configure your frontend origin.
SOCIAL_AUTH_ALLOWED_ORIGINS = []
# Optional server-to-server endpoint for application-owned social login/session handling.
# Use HTTPS when enabling it.
SOCIAL_AUTH_SUCCESS_CALLBACK = ""
# Keep this generated key private. Rotate it to invalidate existing tokens.
SECRET_KEY = "__LENAPI_GENERATED_SECRET_KEY__"
TOKEN = {
    "SECRET_KEY": SECRET_KEY,
    "LIFETIME_SECONDS": 3600,
    "REFRESH_LIFETIME_SECONDS": 2592000,
    "ISSUER": API_TITLE,
}
''',
    "main.py": '''"""Application routes."""

from lenapi import LENAPI

app = LENAPI()


@app.get("/")
def home():
    return {"message": "lenApp is running"}
''',
    "app/__init__.py": '''"""Application package."""
''',
    "app/models.py": '''"""Define project-specific database models here.

The framework-provided User model is included in the first migration
automatically. Subclass it here to add columns to the same user table; the
migration command detects those added columns.
"""

# Uncomment this example to extend the framework User table:
# from sqlalchemy import false
#
# from lenapi import model
# from lenapi.models import User as BaseUser
#
# class User(BaseUser):
#     bio = model.TextField(default="", nullable=True)
#     is_verified = model.BooleanField(
#         default=False, nullable=False, server_default=false()
#     )

# Define other project models below as needed.
''',
    "app/schemas.py": '''"""Project request and response schemas."""

# Default account schemas are supplied by the framework.
from lenapi.authentication import UserPublic, UserRegistration
''',
    "app/admin.py": '''"""Allow-list project models exposed in the LenAPI admin console.

Register only models that administrators should be able to view or manage.
When this file has no registrations, the console exposes no application models.
"""

from lenapi.admin import admin

# Example:
# from .models import Student
#
# admin.register(
#     Student,
#     fields=("person_name", "course"),
#     readonly=("course",),
#     exclude=("password", "private_notes"),
# )
''',
    "lenora.py": '''#!/usr/bin/env python3
"""Project-local command launcher."""

from lenapi_bootstrap import configure_project
configure_project(__file__)

from lenapi.cli import main


if __name__ == "__main__":
    main()
''',
    "alembic.ini": '''[alembic]
script_location = %(here)s/migrations
prepend_sys_path = .
sqlalchemy.url = sqlite:///lenapi.db

[loggers]
keys = root,sqlalchemy,alembic

[handlers]
keys = console

[formatters]
keys = generic

[logger_root]
level = WARN
handlers = console
qualname =

[logger_sqlalchemy]
level = WARN
handlers =
qualname = sqlalchemy.engine

[logger_alembic]
level = INFO
handlers = console
qualname = alembic

[handler_console]
class = StreamHandler
args = (sys.stderr,)
level = NOTSET
formatter = generic

[formatter_generic]
format = %(levelname)-5.5s [%(name)s] %(message)s
datefmt = %H:%M:%S
''',
    "migrations/env.py": '''"""Alembic environment for lenApp models."""

from importlib import import_module

from alembic import context
from sqlalchemy import create_engine, inspect

from lenapi import Model
from lenapi.project import project_namespace, project_object_name
from lenapi.migration_render import render_migration_item

config = context.config


def include_migration_object(obj, name, type_, reflected, compare_to):
    if type_ == "table" and name == project_object_name("lenapi_background_jobs"):
        return config.attributes.get("lenapi_include_background_jobs", False)
    namespace = config.attributes.get("lenapi_project_namespace") or project_namespace()
    if type_ == "table" and namespace and not name.startswith(f"{namespace}_"):
        return False
    if type_ != "table" and namespace:
        table = getattr(obj, "table", None)
        if table is not None and not table.name.startswith(f"{namespace}_"):
            return False
    # A newer LenApi naming convention can assign a name to a unique
    # constraint that an older database already has unnamed. Treat matching
    # column sets as the same constraint instead of generating a duplicate.
    if type_ == "unique_constraint" and not reflected:
        bind = context.get_context().bind
        table = getattr(obj, "table", None)
        columns = tuple(column.name for column in getattr(obj, "columns", ()))
        if bind is not None and table is not None and columns:
            try:
                existing = inspect(bind).get_unique_constraints(table.name)
            except Exception:
                existing = ()
            if any(
                not item.get("name") and tuple(item.get("column_names") or ()) == columns
                for item in existing
            ):
                return False
    return True


def load_app():
    app_path = config.attributes.get("app_import_string", "main:app")
    module_name, _, attribute_path = app_path.partition(":")
    package_name = module_name.rpartition(".")[0]
    models_module = f"{package_name}.app.models" if package_name else "app.models"
    try:
        import_module(models_module)
    except ModuleNotFoundError as exc:
        if exc.name not in {"app", "app.models", models_module, f"{package_name}.app"}:
            raise
    app = import_module(module_name)
    for name in attribute_path.split(".") if attribute_path else []:
        app = getattr(app, name)
    return app


def run_migrations_offline():
    app = load_app()
    context.configure(
        url=app.database.engine.url.render_as_string(hide_password=False),
        target_metadata=Model.metadata,
        version_table=project_object_name("alembic_version"),
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        include_object=include_migration_object,
        render_item=render_migration_item,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    app = load_app()
    engine = app.database.engine

    def configure_and_run(connection):
        context.configure(
            connection=connection,
            target_metadata=Model.metadata,
            version_table=project_object_name("alembic_version"),
            compare_type=True,
            include_object=include_migration_object,
            render_item=render_migration_item,
            render_as_batch=connection.dialect.name == "sqlite",
        )
        with context.begin_transaction():
            context.run_migrations()

    supplied_connection = config.attributes.get("connection")
    if supplied_connection is not None:
        configure_and_run(supplied_connection)
        return

    with engine.connect() as connection:
        existing_tables = set(inspect(connection).get_table_names()) - {project_object_name("alembic_version")}
        if connection.in_transaction():
            connection.commit()
        if (config.attributes.get("lenapi_initial_revision", False) and existing_tables
                and connection.dialect.name == "sqlite"):
            with create_engine("sqlite://").connect() as empty_connection:
                configure_and_run(empty_connection)
        else:
            configure_and_run(connection)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
''',
    "migrations/script.py.mako": '''"""${message}

Revision ID: ${up_revision}
Revises: ${down_revision | comma,n}
Create Date: ${create_date}
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
${imports if imports else ""}

revision: str = ${repr(up_revision)}
down_revision: Union[str, None] = ${repr(down_revision)}
branch_labels: Union[str, Sequence[str], None] = ${repr(branch_labels)}
depends_on: Union[str, Sequence[str], None] = ${repr(depends_on)}


def upgrade() -> None:
    ${upgrades if upgrades else "pass"}


def downgrade() -> None:
    ${downgrades if downgrades else "pass"}
''',
    "migrations/versions/__init__.py": "",
    "migrations/versions/.gitkeep": "",
    "README.md": '''[LenAPI documentation](https://lenapi.site)
''',
    "tests/__init__.py": '''"""Project test package. Run its tests with ``python lenora.py test``."""
''',
    "pytest.ini": '''[pytest]
python_files = test_*.py *_test.py
''',
}


def _run_registered_background_worker(module_name: str, app) -> None:
    """Run a queue exported by main.py after its storage migration is applied."""
    module = import_module(module_name)
    queue = (
        getattr(module, "background_queue", None)
        or getattr(module, "queue", None)
        or getattr(app, "background_queue", None)
        or getattr(app, "queue", None)
    )
    if queue is None:
        logger.info(
            "Background queue storage is ready. Export `queue` or `background_queue` from the app module to run handlers."
        )
        return
    if not hasattr(queue, "run_worker"):
        raise TypeError("the app's queue/background_queue must be a lenApi BackgroundQueue")
    import asyncio
    asyncio.run(queue.run_worker())


def _mounted_app_reload_dirs(app_import_string: str, fallback: Path) -> list[str]:
    """Return project directories Uvicorn should watch for mounted app changes."""
    module_name, separator, attribute_path = app_import_string.partition(":")
    if not separator:
        raise ValueError("ASGI app must use an import string such as 'main:app'")
    application = import_module(module_name)
    for attribute in attribute_path.split(".") if attribute_path else []:
        application = getattr(application, attribute)

    directories: set[Path] = set()
    visited: set[int] = set()

    def collect(current):
        if id(current) in visited:
            return
        visited.add(id(current))
        project_dir = getattr(current, "project_dir", None)
        directories.add(Path(project_dir).resolve() if project_dir else fallback.resolve())
        for mounted in getattr(current, "_mounted_apps", {}).values():
            collect(mounted)

    collect(application)
    return [str(path) for path in sorted(directories)]


def _deployment_config_findings(settings, *, deploy: bool = False):
    """Return safe-to-print project configuration findings without secrets."""
    findings: list[tuple[str, str]] = []

    def add(level, message):
        findings.append((level, message))

    if deploy and bool(getattr(settings, "DEBUG", False)):
        add("ERROR", "DEBUG must be False for deployment")

    token_settings = getattr(settings, "TOKEN", {})
    token_secret = token_settings.get("SECRET_KEY") if isinstance(token_settings, dict) else None
    secret = token_secret or getattr(settings, "SECRET_KEY", None)
    if not isinstance(secret, str) or len(secret) < 32 or "__LENAPI_" in secret:
        add("ERROR" if deploy else "WARNING", "SECRET_KEY must be a private value with at least 32 characters")

    auth_method = str(getattr(settings, "AUTHENTICATION", "jwt")).strip().lower()
    if auth_method == "api_key":
        api_key = getattr(settings, "API_KEY", None)
        if not isinstance(api_key, str) or len(api_key) < 32 or "__LENAPI_" in api_key:
            add("ERROR" if deploy else "WARNING", "API_KEY authentication requires a private key with at least 32 characters")

    security_storage = str(getattr(settings, "SECURITY_STORAGE", "database")).strip().lower()
    if security_storage not in {"database", "redis", "memory"}:
        add("ERROR", "SECURITY_STORAGE must be database, redis, or memory")
    elif deploy and security_storage == "memory":
        add("ERROR", "SECURITY_STORAGE=memory is process-local and unsuitable for deployment")

    cache_backend = str(getattr(settings, "CACHE_BACKEND", "memory")).strip().lower()
    if cache_backend not in {"memory", "database", "redis"}:
        add("ERROR", "CACHE_BACKEND must be memory, database, or redis")
    elif deploy and cache_backend == "memory":
        add("WARNING", "CACHE_BACKEND=memory is process-local and is not shared between workers")

    database_type = str(getattr(settings, "DATABASE_TYPE", "sqlite")).strip().lower()
    database_url = getattr(settings, "DATABASE_URL", None)
    supported_types = {"sqlite", "mysql", "postgres", "postgresql", "mongodb"}
    if database_type not in supported_types:
        add("ERROR", "DATABASE_TYPE must be sqlite, mysql, postgresql, or mongodb")
    elif not isinstance(database_url, str) or not database_url.strip():
        add("ERROR", "DATABASE_URL must be set")
    else:
        try:
            parsed = urlparse(database_url.strip())
        except ValueError:
            parsed = None
            add("ERROR", "DATABASE_URL is not a valid URL")
        if parsed is not None:
            url_backend = parsed.scheme.partition("+")[0].lower()
            if url_backend == "postgres":
                url_backend = "postgresql"
            expected_backend = "postgresql" if database_type == "postgres" else database_type
            if url_backend != expected_backend:
                add("ERROR", "DATABASE_URL scheme does not match DATABASE_TYPE")
            if (
                database_type == "mongodb"
                and not parsed.path.strip("/")
                and not getattr(settings, "MONGODB_DATABASE", "")
            ):
                add("ERROR", "MongoDB DATABASE_URL needs a database name in its path or MONGODB_DATABASE")

    if deploy:
        if bool(getattr(settings, "ADMIN_ENABLED", False)) and getattr(settings, "ADMIN_COOKIE_SECURE", None) is False:
            add("ERROR", "ADMIN_COOKIE_SECURE must not be False for deployment")
        if bool(getattr(settings, "SAFE_GUARD_DOCS_URL", False)) and getattr(settings, "DOCS_COOKIE_SECURE", None) is False:
            add("ERROR", "DOCS_COOKIE_SECURE must not be False for deployment")
        if security_storage == "redis" or cache_backend == "redis":
            try:
                redis_url = urlparse(str(getattr(settings, "REDIS_URL", "")))
                valid_redis_url = redis_url.scheme in {"redis", "rediss"} and bool(redis_url.hostname)
            except ValueError:
                valid_redis_url = False
            if not valid_redis_url:
                add("ERROR", "REDIS_URL must be a valid redis:// or rediss:// URL")

    return findings


def _configure_email_settings(command, parser):
    project_dir = Path.cwd()
    settings_path = project_dir / "settings.py"
    if not (project_dir / "lenora.py").is_file() or not settings_path.is_file():
        parser.error(f"run `python lenora.py {command}` from a LenAPI project directory")
    try:
        contents = settings_path.read_text(encoding="utf-8")
        tree = ast.parse(contents, filename=str(settings_path))
    except (OSError, SyntaxError) as exc:
        parser.error(f"could not read settings.py: {exc}")
    existing = set()
    for statement in tree.body:
        targets = statement.targets if isinstance(statement, ast.Assign) else (
            [statement.target] if isinstance(statement, ast.AnnAssign) else []
        )
        existing.update(target.id for target in targets if isinstance(target, ast.Name))
    defaults = {
        "email_smtp": {
            "EMAIL_HOST": '"smtp.example.com"', "EMAIL_PORT": "587",
            "EMAIL_USERNAME": '"support@example.com"',
            "EMAIL_PASSWORD": 'os.getenv("EMAIL_PASSWORD")',
            "EMAIL_USE_TLS": "True",
            "EMAIL_USE_SSL": "False", "EMAIL_TIMEOUT": "30",
            "SAME_DOMAIN": "True", "ALLOW_EMAIL_DOMAINS": "[]",
            "DISALLOWED_EMAIL_DOMAINS": "[]", "EMAIL_VERIFY_TLS": "True",
            "EMAIL_MAX_MESSAGE_SIZE": "35 * 1024 * 1024",
            "EMAIL_MAX_BODY_SIZE": "1024 * 1024", "EMAIL_MAX_RECIPIENTS": "50",
            "EMAIL_MAX_CONCURRENT_SENDS": "5", "EMAIL_MAX_ATTACHMENT_SIZE": "10 * 1024 * 1024",
            "EMAIL_MAX_TOTAL_ATTACHMENT_SIZE": "25 * 1024 * 1024", "EMAIL_MAX_ATTACHMENTS": "10",
            "EMAIL_RETAIN_SENT": "False", "EMAIL_RETAIN_TIME": "3600",
            "EMAIL_FAILED_RETENTION_SECONDS": "3600", "EMAIL_MAX_RETRIES": "1",
            "EMAIL_RETRY_DELAY_SECONDS": "60", "EMAIL_RATE_LIMIT": '"100/minute"',
            "EMAIL_ATTACHMENT_ROOTS": "[]", "EMAIL_QUEUE_KEY": 'os.getenv("EMAIL_QUEUE_KEY")',
            "EMAIL_QUEUE_ALLOW_PLAINTEXT": "False",
        },
        "email_imap": {
            "EMAIL_IMAP_HOST": '"imap.example.com"', "EMAIL_IMAP_PORT": "993",
            "EMAIL_IMAP_USERNAME": '"support@example.com"',
            "EMAIL_IMAP_PASSWORD": 'os.getenv("EMAIL_IMAP_PASSWORD")',
            "EMAIL_IMAP_USE_SSL": "True",
        },
        "email_pop": {
            "EMAIL_POP_HOST": '"pop.example.com"', "EMAIL_POP_PORT": "995",
            "EMAIL_POP_USERNAME": '"support@example.com"',
            "EMAIL_POP_PASSWORD": 'os.getenv("EMAIL_POP_PASSWORD")',
            "EMAIL_POP_USE_SSL": "True",
        },
    }[command]
    missing = [f"{name} = {value}" for name, value in defaults.items() if name not in existing]
    if (command == "email_smtp" and "EMAIL_FROM" not in existing
            and not re.search(r"(?m)^\s*#\s*EMAIL_FROM\s*=", contents)):
        missing.append('# EMAIL_FROM = "support@example.com"  # Defaults to EMAIL_USERNAME')
    if not missing:
        print("Email settings already exist; settings.py was not changed.")
        return
    try:
        with settings_path.open("a", encoding="utf-8") as settings_file:
            has_os = any(isinstance(node, ast.Import) and any(
                alias.name == "os" and alias.asname in (None, "os") for alias in node.names
            ) for node in tree.body)
            imports = "" if has_os else "import os\n"
            settings_file.write(f"\n\n# Optional {command} settings\n" + imports + "\n".join(missing) + "\n")
    except OSError as exc:
        parser.error(f"could not update settings.py: {exc}")
    print("Added missing email settings to settings.py.")


def _main() -> None:
    parser = argparse.ArgumentParser(
        prog=Path(sys.argv[0]).name,
        description="lenApi project tools",
        epilog=(
            "Examples:\n"
            "  lenora.py startproject myproject\n"
            "  lenora.py apikey\n"
            "  lenora.py run --port 8010\n"
            "  lenora.py migration --message add_users\n\n"
            "For flags and arguments for a command, run: "
            "lenora.py <command> --help"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    run_command = commands.add_parser("run", aliases=["runserver"], help="run the ASGI development server")
    run_command.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    run_command.add_argument("--host", help="host to bind (default: project settings or 127.0.0.1)")
    run_command.add_argument("--port", type=int, help="port to bind (default: project settings or 8009)")
    reload_options = run_command.add_mutually_exclusive_group()
    reload_options.add_argument("--reload", dest="reload", action="store_true", help="reload when project files change (default)")
    reload_options.add_argument("--no-reload", dest="reload", action="store_false", help="disable automatic reload")
    run_command.set_defaults(reload=True)

    startproject = commands.add_parser("startproject", help="create a new lenApi project")
    startproject.add_argument("name", nargs="?", default="lenApp", help="project folder name (default: lenApp)")

    commands.add_parser(
        "repair-settings",
        help="recreate the project settings.py only when it is missing",
    )
    for command, help_text in (
        ("email_smtp", "configure outgoing SMTP email"),
        ("email_imap", "configure incoming IMAP email"),
        ("email_pop", "configure incoming POP email"),
    ):
        commands.add_parser(command, help=help_text)
    check_command = commands.add_parser(
        "check", help="check project settings; use --deploy for production safeguards"
    )
    check_command.add_argument("--deploy", action="store_true", help="fail on development-only production settings")

    apikey_command = commands.add_parser(
        "apikey", help="enable API-key authentication, add its model, and migrate"
    )
    apikey_command.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")

    migration = commands.add_parser("migration", help="generate and apply a migration from model changes")
    migration.add_argument("--message", "-m", default="schema update", help="migration description")
    migration.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    migration.add_argument("--dry-run", action="store_true", help="preview schema changes without applying or writing a revision")
    migrate = commands.add_parser("migrate", help="apply pending migrations to the database")
    migrate.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    background_worker = commands.add_parser(
        "background-worker", help="migrate durable background queue storage and run a registered worker"
    )
    background_worker.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    background_worker.add_argument("--message", "-m", default="activate background worker")
    showmigrations = commands.add_parser("showmigrations", help="show local and applied database migration history")
    showmigrations.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    repair_migrations = commands.add_parser(
        "repair-migrations", help="rebuild migration history from the live schema and current models while preserving application data"
    )
    repair_migrations.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    repair_migrations.add_argument(
        "--message", "-m", default="repaired schema baseline",
        help="description for the regenerated migration",
    )
    clear_migrations = commands.add_parser(
        "clear_migrations", help="clear migration files and version history for an empty database only"
    )
    clear_migrations.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    delete_migrations = commands.add_parser(
        "delete_migrations", help="confirm and delete all database tables and local migration revisions"
    )
    delete_migrations.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    admin_command = commands.add_parser(
        "admin", help="create an administrator account for private Swagger documentation"
    )
    admin_command.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")

    generate_test = commands.add_parser("generate_test", help="generate pytest endpoint coverage from the app routes")
    generate_test.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    run_test = commands.add_parser("run_test", help="run pytest and list the API endpoints covered by generated tests")
    run_test.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    run_test.add_argument("paths", nargs="*", help="optional pytest files or directories")
    run_test_output = commands.add_parser(
        "run_test_output", help="run pytest in the terminal and write a CSV test report"
    )
    run_test_output.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    run_test_output.add_argument(
        "--output", default="outputs/lenapi_pytest_results.csv",
        help="CSV report path (default: outputs/lenapi_pytest_results.csv)",
    )
    run_test_output.add_argument("paths", nargs="*", help="optional pytest files or directories")
    test_command = commands.add_parser(
        "test", help="generate endpoint checks, run tests, and write a CSV report"
    )
    test_command.add_argument("--app", default=DEFAULT_APP, help=f"ASGI app import string (default: {DEFAULT_APP})")
    test_command.add_argument(
        "--output", default="outputs/lenapi_test_results.csv",
        help="CSV report path (default: outputs/lenapi_test_results.csv)",
    )
    test_command.add_argument("paths", nargs="*", help="optional pytest files or directories")

    args = parser.parse_args()
    # Keep the former spelling working for existing projects and scripts.
    if args.command == "runserver":
        args.command = "run"

    if args.command in {"run_test", "run_test_output", "test"} and find_spec("pytest") is None:
        parser.error("pytest is missing; reinstall lenApi or install it with `python -m pip install pytest`")

    if args.command == "check":
        if not (Path.cwd() / "lenora.py").is_file() or not (Path.cwd() / "settings.py").is_file():
            parser.error("run `lenora.py check` from a project directory with lenora.py and settings.py")
        try:
            project_settings = import_module("settings")
        except Exception as exc:
            logger.error("Could not load settings.py (%s). Check the project settings locally.", type(exc).__name__)
            raise SystemExit(2) from exc
        findings = _deployment_config_findings(project_settings, deploy=args.deploy)
        errors = 0
        for level, message in findings:
            print(f"{level}: {message}")
            errors += level == "ERROR"
        if errors:
            print("Deployment configuration check failed." if args.deploy else "Configuration check failed.")
            raise SystemExit(1)
        print("Deployment configuration check passed." if args.deploy else "Configuration check passed.")
        return

    if args.command == "run":
        project_settings = None
        if (Path.cwd() / "settings.py").is_file():
            project_settings = import_module("settings")
        args.host = args.host or getattr(project_settings, "HOST", "") or DEFAULT_HOST
        args.port = args.port or int(getattr(project_settings, "PORT", DEFAULT_PORT))

    if args.command == "startproject":
        if not args.name.isidentifier():
            parser.error("project name must be a valid Python package name")
        if args.name.lower() == "lenora":
            parser.error("'lenora' is reserved for the LenAPI framework; choose another project name")
        project_dir = Path.cwd() / args.name
        if project_dir.exists():
            parser.error(f"{project_dir} already exists")
        try:
            for relative_path, contents in PROJECT_FILES.items():
                destination = project_dir / relative_path
                destination.parent.mkdir(parents=True, exist_ok=True)
                if relative_path == "settings.py":
                    parent_name = re.sub(r"[^a-z0-9_]+", "_", Path.cwd().name.lower()).strip("_")
                    if not parent_name or not parent_name[0].isalpha():
                        parent_name = f"project_{parent_name}"
                    contents = contents.replace("__LENAPI_PROJECT_NAME__", args.name)
                    namespace = f"{parent_name}_{args.name.lower()}"
                    if len(namespace) > 30:
                        digest = hashlib.sha256(namespace.encode("utf-8")).hexdigest()[:8]
                        namespace = f"{namespace[:21].rstrip('_')}_{digest}"
                    contents = contents.replace("__LENAPI_PROJECT_NAMESPACE__", namespace)
                if relative_path == "settings.py":
                    contents = contents.replace(
                        "__LENAPI_GENERATED_SECRET_KEY__", secrets.token_urlsafe(48)
                    )
                    contents = contents.replace(
                        "__LENAPI_GENERATED_API_KEY__", secrets.token_urlsafe(32)
                    )
                destination.write_text(contents, encoding="utf-8")
                if relative_path == "lenora.py":
                    destination.chmod(0o755)
        except OSError as exc:
            import shutil
            shutil.rmtree(project_dir, ignore_errors=True)
            parser.error(f"could not create project: {exc}")
        print(f"Created lenApi project in {project_dir}")
        print(f"Next: cd {args.name} && lenora.py migration && lenora.py run")
        return

    if args.command in {"email_smtp", "email_imap", "email_pop"}:
        _configure_email_settings(args.command, parser)
        return

    if args.command == "repair-settings":
        project_dir = Path.cwd()
        settings_path = project_dir / "settings.py"
        if not (project_dir / "lenora.py").is_file():
            parser.error("run `python lenora.py repair-settings` from a lenApi project directory")
        if settings_path.exists():
            parser.error("settings.py already exists; it was not changed")

        contents = PROJECT_FILES["settings.py"]
        contents = contents.replace(
            "__LENAPI_GENERATED_SECRET_KEY__", secrets.token_urlsafe(48)
        ).replace(
            "__LENAPI_GENERATED_API_KEY__", secrets.token_urlsafe(32)
        )
        created = False
        try:
            with settings_path.open("x", encoding="utf-8") as settings_file:
                created = True
                settings_file.write(contents)
        except FileExistsError:
            parser.error("settings.py already exists; it was not changed")
        except OSError as exc:
            if created:
                settings_path.unlink(missing_ok=True)
            parser.error(f"could not recreate settings.py: {exc}")
        print(f"Recreated {settings_path} with default project settings and fresh keys.")
        print("Review the settings before starting the app; provider credentials remain blank.")
        return

    if args.command == "apikey":
        settings_path = Path.cwd() / "settings.py"
        models_path = Path.cwd() / "app" / "models.py"
        if not settings_path.is_file() or not models_path.is_file():
            parser.error("run `python lenora.py apikey` from a project with settings.py and app/models.py")

        settings_source = settings_path.read_text(encoding="utf-8")
        settings_lines = settings_source.splitlines()
        auth_setting_found = False
        for index, line in enumerate(settings_lines):
            key, separator, _value = line.partition("=")
            if separator and key.strip() == "AUTHENTICATION":
                settings_lines[index] = 'AUTHENTICATION = "api_key"'
                auth_setting_found = True
                break
        if not auth_setting_found:
            settings_lines.extend(['', 'AUTHENTICATION = "api_key"'])
        settings_path.write_text("\n".join(settings_lines) + "\n", encoding="utf-8")

        models_source = models_path.read_text(encoding="utf-8")
        has_api_key_model = any(
            line.lstrip().startswith("class APIKey(")
            for line in models_source.splitlines()
        )
        if not has_api_key_model:
            api_key_model = '''\n\n# Added by `python lenora.py apikey`.
from datetime import datetime
from lenapi import model


class APIKey(model.Model):
    user_id = model.ForeignKeyField("user.id", model=model.CASCADE, nullable=False)
    key_hash = model.StringField(max_length=64, unique=True, nullable=False)
    is_active = model.BooleanField(default=True, nullable=False)
    created_at = model.DateTimeField(default=datetime.utcnow, nullable=False)
    revoked_at = model.DateTimeField(nullable=True)
'''
            with models_path.open("a", encoding="utf-8") as models_file:
                models_file.write(api_key_model)
            print(f"Added APIKey model to {models_path}")
        else:
            print("APIKey model already exists; leaving app/models.py unchanged.")

        print('Enabled AUTHENTICATION = "api_key" in settings.py.')
        # Re-enter the standard migration path so existing revisions are
        # checked and only actual schema changes are generated and applied.
        sys.argv = [
            sys.argv[0], "migration", "--app", args.app,
            "--message", "activate API-key authentication",
        ]
        _main()
        return

    if args.command in {"generate_test", "run_test", "run_test_output", "test"}:
        module_name, separator, attribute_path = args.app.partition(":")
        if not separator or not module_name:
            parser.error("--app must use the form package.module:app")
        app = import_module(module_name)
        for attribute in attribute_path.split("."):
            app = getattr(app, attribute)
        if not hasattr(app, "routes") or not hasattr(app, "websocket_routes"):
            parser.error(f"{args.app} is not a lenApi application")

        http_endpoints = sorted(
            (method.lower(), route.path)
            for route in app.routes
            for method in route.methods
        )
        websocket_endpoints = sorted(route.path for route in app.websocket_routes)
        generated_test_temp = None
        if args.command in {"generate_test", "test"}:
            if args.command == "generate_test":
                test_dir = Path.cwd() / "tests"
                test_dir.mkdir(parents=True, exist_ok=True)
                destination = test_dir / "test_generated_endpoints.py"
            else:
                generated_test_temp = tempfile.TemporaryDirectory(prefix="lenapi-generated-tests-")
                destination = Path(generated_test_temp.name) / "test_generated_endpoints.py"
            websocket_test_source = (
                '''@pytest.mark.parametrize("path", WEBSOCKET_ENDPOINTS)
def test_websocket_endpoint_is_registered(path):
    app = load_app()
    assert any(route.path == path for route in app.websocket_routes)
'''
                if websocket_endpoints else ""
            )
            generated_source = f'''"""Generated endpoint registration and OpenAPI coverage."""

from importlib import import_module
import sys

import pytest

from lenapi.openapi import build_openapi

APP_IMPORT_STRING = {args.app!r}
HTTP_ENDPOINTS = {http_endpoints!r}
WEBSOCKET_ENDPOINTS = {websocket_endpoints!r}
PROJECT_ROOT = {str(Path.cwd().resolve())!r}
FRAMEWORK_ROOT = {str(Path(__file__).resolve().parents[1])!r}


def load_app():
    # Resolve the app from this project even when its parent directory has a
    # different main.py. Put the installed/source framework first so a
    # project-local compatibility module cannot shadow the lenapi package.
    for path in (PROJECT_ROOT, FRAMEWORK_ROOT):
        while path in sys.path:
            sys.path.remove(path)
    sys.path.insert(0, PROJECT_ROOT)
    sys.path.insert(0, FRAMEWORK_ROOT)
    module_name, _, attribute_path = APP_IMPORT_STRING.partition(":")
    app = import_module(module_name)
    for attribute in attribute_path.split(".") if attribute_path else []:
        app = getattr(app, attribute)

    return app


@pytest.mark.parametrize(("method", "path"), HTTP_ENDPOINTS)
def test_http_endpoint_is_registered_and_documented(method, path):
    app = load_app()
    assert any(route.path == path and method.upper() in route.methods for route in app.routes)
    openapi = build_openapi(app, title=app.title, version=app.version)
    assert method in openapi["paths"][path]

{websocket_test_source}
'''
            destination.write_text(generated_source, encoding="utf-8")
            print(f"Generated endpoint checks: {len(http_endpoints) + len(websocket_endpoints)}")
            if args.command == "generate_test":
                print(f"Generated {destination}")
            print(f"HTTP endpoints covered: {len(http_endpoints)}")
            for method, path in http_endpoints:
                print(f"  {method.upper():7} {path}")
            for path in websocket_endpoints:
                print(f"  WEBSOCKET {path}")
            if args.command == "generate_test":
                return

        print("Endpoints covered by generated route tests:")
        for method, path in http_endpoints:
            print(f"  {method.upper():7} {path}")
        for path in websocket_endpoints:
            print(f"  WEBSOCKET {path}")
        sys.stdout.flush()

        if args.command == "test":
            pytest_args = [*args.paths]
            if not pytest_args and (Path.cwd() / "tests").is_dir():
                pytest_args.append("tests")
            pytest_args.append(str(destination))
            project_dir = Path.cwd().resolve()
            pytest_args = [
                str((project_dir / path).resolve()) if not Path(path).is_absolute() else path
                for path in pytest_args
            ]
        elif args.paths:
            pytest_args = [*args.paths]
        else:
            pytest_args = []
            if (Path.cwd() / "test.py").is_file():
                pytest_args.append("test.py")
            if (Path.cwd() / "tests").is_dir():
                pytest_args.append("tests")
            if not pytest_args:
                pytest_args = ["tests"]
        command = [sys.executable, "-m", "pytest", "-q"]
        if args.command in {"run_test_output", "test"}:
            with tempfile.TemporaryDirectory(prefix="lenapi-pytest-") as temp_dir:
                junit_path = Path(temp_dir) / "results.xml"
                run_options = {}
                if args.command == "test":
                    project_dir = Path.cwd().resolve()
                    framework_root = str(Path(__file__).resolve().parents[1])
                    environment = os.environ.copy()
                    search_paths = [framework_root, str(project_dir)]
                    if environment.get("PYTHONPATH"):
                        search_paths.append(environment["PYTHONPATH"])
                    environment["PYTHONPATH"] = os.pathsep.join(search_paths)
                    run_options = {"cwd": project_dir.parent, "env": environment}
                result = subprocess.run(
                    [*command, "--junitxml", str(junit_path), *pytest_args], check=False,
                    **run_options,
                )
                if not junit_path.is_file():
                    logger.error("pytest did not create its JUnit report; see the pytest output above.")
                    if generated_test_temp is not None:
                        generated_test_temp.cleanup()
                    raise SystemExit(result.returncode or 1)
                suites = ET.parse(junit_path).getroot()
                cases = suites.findall(".//testcase")
                case_results = []
                for case in cases:
                    issue = next(
                        (case.find(tag) for tag in ("failure", "error", "skipped") if case.find(tag) is not None),
                        None,
                    )
                    outcome = "SKIP" if issue is not None and issue.tag == "skipped" else (
                        "FAIL" if issue is not None else "PASS"
                    )
                    details = "" if issue is None else (issue.get("message") or issue.text or "").strip()
                    case_results.append((case.get("classname", ""), case.get("name", ""), outcome, details))
                passed = sum(outcome == "PASS" for _class_name, _name, outcome, _details in case_results)
                failed = sum(outcome == "FAIL" for _class_name, _name, outcome, _details in case_results)
                skipped = sum(outcome == "SKIP" for _class_name, _name, outcome, _details in case_results)
                report_path = Path(args.output).expanduser()
                if not report_path.is_absolute():
                    report_path = Path.cwd() / report_path
                report_path.parent.mkdir(parents=True, exist_ok=True)
                with report_path.open("w", newline="", encoding="utf-8") as report_file:
                    writer = csv.writer(report_file)
                    writer.writerow(["check_type", "method", "endpoint", "result", "details"])
                    writer.writerow(["pytest summary", "", "", "PASS" if result.returncode == 0 else "FAIL",
                                     f"{passed} passed, {failed} failed, {skipped} skipped"])
                    endpoint_result = "PASS" if result.returncode == 0 else "REVIEW"
                    for method, path in http_endpoints:
                        writer.writerow([
                            "generated route/OpenAPI check", method.upper(), path, endpoint_result,
                            "See pytest case rows for the suite outcome",
                        ])
                    for path in websocket_endpoints:
                        writer.writerow([
                            "generated WebSocket route check", "WEBSOCKET", path, endpoint_result,
                            "See pytest case rows for the suite outcome",
                        ])
                    for class_name, name, outcome, details in case_results:
                        writer.writerow(["pytest case", "", f"{class_name}::{name}", outcome, details])
                print(f"CSV report written to {report_path}")
        else:
            result = subprocess.run([*command, *pytest_args], check=False)
        if generated_test_temp is not None:
            generated_test_temp.cleanup()
        raise SystemExit(result.returncode)

    if args.command == "run":
        try:
            import uvicorn
        except ImportError:
            parser.error("run requires Uvicorn; install LenApi with `python -m pip install lenapi`")
        print(f"lenApi server: http://{args.host}:{args.port}", flush=True)
        run_options = {}
        if args.reload:
            try:
                run_options["reload_dirs"] = _mounted_app_reload_dirs(args.app, Path.cwd())
            except (ImportError, AttributeError, OSError, ValueError) as exc:
                parser.error(f"could not inspect mounted apps for reload: {exc}")
        uvicorn.run(
            args.app, host=args.host, port=args.port, reload=args.reload, **run_options
        )
        return

    try:
        from alembic import command
        from alembic.config import Config
    except ImportError:
        parser.error("migrations require Alembic; install lenApi dependencies with `pip install -e .`")

    ini_path = Path.cwd() / "alembic.ini"
    if not ini_path.is_file():
        parser.error(f"{ini_path} not found; run this command from your lenApi project directory")
    config = Config(str(ini_path))
    config.attributes["app_import_string"] = args.app
    # Register project ORM classes before Alembic reads Model.metadata. Do not
    # rely on main.py importing app.models as a side effect.
    from .models import ReservedModelNameError

    try:
        import_module("app.models")
    except ReservedModelNameError as exc:
        parser.error(str(exc))
    except ModuleNotFoundError as exc:
        if exc.name not in {"app", "app.models"}:
            raise
    module_name, _, attribute_path = args.app.partition(":")
    try:
        app = import_module(module_name)
    except ReservedModelNameError as exc:
        parser.error(str(exc))
    for attribute in attribute_path.split(".") if attribute_path else []:
        app = getattr(app, attribute)

    # The application settings are authoritative. The environment can contain
    # a namespace left by another mounted/imported project in this process, so
    # do not classify this project's migration files using that stale value.
    configured_namespace = getattr(app, "project_namespace", None)
    namespace = (
        configured_namespace.strip().lower()
        if isinstance(configured_namespace, str) and configured_namespace.strip()
        else project_namespace()
    )
    if namespace:
        os.environ["LENAPI_PROJECT_NAMESPACE"] = namespace
    config.attributes["lenapi_project_namespace"] = namespace
    version_table = project_object_name("alembic_version")

    def confirm_project_orphans(names, kind):
        names = sorted(names)
        if not names:
            return
        print(f"Orphaned {kind} in project namespace '{namespace}':")
        for name in names:
            print(f"  - {name}")
        answer = input("Drop these project-owned objects before continuing? [y/N]: ").strip().lower()
        if answer not in {"y", "yes"}:
            parser.error("cancelled; no orphaned objects or migration history were changed")

    if args.command == "admin":
        import asyncio
        from getpass import getpass

        username = input("Admin username: ").strip()
        password = getpass("Password: ")
        confirm_password = getpass("Confirm password: ")
        email = input("Email: ").strip()
        if password != confirm_password:
            parser.error("passwords do not match")
        if app.docs_guard is None:
            parser.error("admin accounts require a configured SQL or MongoDB database")
        try:
            is_first_admin = not asyncio.run(app.docs_guard.has_superuser())
            app.docs_guard.create_admin(
                username, email, password, is_superuser=is_first_admin
            )
        except (ValueError, RuntimeError) as exc:
            message = str(exc)
            cause = exc.__cause__
            if cause is not None:
                # Include the actionable DBAPI detail (for example, a missing
                # table) while redacting credentials in any URL-like text.
                cause_detail = str(cause).splitlines()[0]
                cause_detail = re.sub(
                    r"(?i)(://[^:/\s]+:)[^@/\s]+@", r"\1***@", cause_detail
                )
                message = f"{message} ({type(cause).__name__}: {cause_detail})"
            parser.error(message)
        print("Administrator account created successfully.")
        if app.mongodb is not None:
            import asyncio
            asyncio.run(app.mongodb.aclose())
        elif app.database is not None:
            app.database.close()
        return

    if app.mongodb is not None:
        if args.command == "migration" and args.dry_run:
            from .mongodb import MongoDocument

            def document_models(base):
                models = []
                for document_model in base.__subclasses__():
                    models.append(document_model)
                    models.extend(document_models(document_model))
                return models

            expected_collections = {
                document_model._collection_name()
                for document_model in document_models(MongoDocument)
            }
            expected_collections.update({
                project_object_name("admin_user"),
                project_object_name("lenapi_admin_sessions"),
                project_object_name("lenapi_security_store"),
            })
            existing_collections = set(app.mongodb.database.list_collection_names())
            owned_collections = {
                name for name in existing_collections
                if namespace and name.startswith(f"{namespace}_")
            }
            missing_collections = expected_collections - existing_collections
            orphaned_collections = owned_collections - expected_collections
            print("MongoDB collection preview (dry run; nothing was changed):")
            for name in sorted(missing_collections):
                print(f"  CREATE {name}")
            for name in sorted(orphaned_collections):
                print(f"  ORPHAN (migration would request confirmation before dropping) {name}")
            if not missing_collections and not orphaned_collections:
                print("  No collection changes detected.")
            import asyncio
            asyncio.run(app.mongodb.aclose())
            return
        if args.command == "background-worker":
            _run_registered_background_worker(module_name, app)
            return
        if args.command == "delete_migrations":
            collection_names = set(app.mongodb.database.list_collection_names())
            owned_collections = {
                name for name in collection_names if namespace and name.startswith(f"{namespace}_")
            }
            print("Project collections selected for deletion:")
            for name in sorted(owned_collections):
                print(f"  - {name}")
            answer = input("Delete these project collections and local migration revisions? [y/N]: ").strip().lower()
            if answer not in {"y", "yes"}:
                print("Cancelled; no collections or migration files were deleted.")
                import asyncio
                asyncio.run(app.mongodb.aclose())
                return
            import asyncio
            try:
                database = app.mongodb.database
                for collection_name in owned_collections:
                    database.drop_collection(collection_name)
                revisions_dir = Path.cwd() / "migrations" / "versions"
                for path in revisions_dir.glob("*.py") if revisions_dir.exists() else []:
                    if path.name != "__init__.py":
                        path.unlink()
                logger.info("Deleted %d project MongoDB collections and local migration revisions.", len(owned_collections))
            finally:
                asyncio.run(app.mongodb.aclose())
            return
        if args.command == "showmigrations":
            print("MongoDB does not use Alembic revisions; LenApi initializes imported document collections.")
            return
        if args.command in {"repair-migrations", "clear_migrations"}:
            parser.error("this migration command applies only to SQL databases; MongoDB has no Alembic history")
        from .mongodb import MongoDocument

        def document_models(base):
            models = []
            for document_model in base.__subclasses__():
                models.append(document_model)
                models.extend(document_models(document_model))
            return models

        import asyncio
        created_collections = []
        try:
            existing_collections = set(app.mongodb.database.list_collection_names())
            collection_names_to_create = {
                document_model._collection_name()
                for document_model in document_models(MongoDocument)
            }
            collection_names_to_create.update({
                project_object_name("admin_user"),
                project_object_name("lenapi_admin_sessions"),
                project_object_name("lenapi_security_store"),
            })
            orphaned = {
                name for name in existing_collections
                if namespace and name.startswith(f"{namespace}_")
                and name not in collection_names_to_create
            }
            confirm_project_orphans(orphaned, "MongoDB collections")
            for name in orphaned:
                app.mongodb.database.drop_collection(name)
            for collection_name in sorted(collection_names_to_create):
                if collection_name not in existing_collections:
                    app.mongodb.database.create_collection(collection_name)
                    existing_collections.add(collection_name)
                    created_collections.append(collection_name)
            app.mongodb.collection(project_object_name("admin_user")).create_index("username", unique=True)
            app.mongodb.collection(project_object_name("admin_user")).create_index("email", unique=True)
        finally:
            asyncio.run(app.mongodb.aclose())
        if created_collections:
            logger.info("Created MongoDB collections: %s", ", ".join(sorted(created_collections)))
        else:
            logger.info("MongoDB is up to date; no collections created.")
        return

    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from alembic.script import ScriptDirectory
    from sqlalchemy import MetaData, Table, create_engine, inspect, select, text
    from lenapi import Model

    engine = app.database.engine
    revisions = Path.cwd() / "migrations" / "versions"
    if namespace and args.command not in {"delete_migrations", "repair-migrations"}:
        # Never read or adopt the legacy global alembic_version table: it may
        # belong to another project using the same database. Also refuse to
        # replay a pre-namespace local chain into the shared database.
        legacy_create_tables = []
        for path in sorted(revisions.glob("*.py")) if revisions.exists() else []:
            if path.name == "__init__.py":
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if not (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "op"
                    and func.attr == "create_table"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    continue
                table_name = node.args[0].value
                # Projects may share a database while retaining independent
                # namespaced migrations (for example testinglenapi_win_* and
                # testinglenapi_games_*). Those are foreign project objects,
                # not unsafe pre-namespace revisions.
                project_name = getattr(app, "project_name", None)
                namespace_root = (
                    namespace[:-(len(project_name) + 1)] + "_"
                    if project_name and namespace.endswith(f"_{project_name}")
                    else None
                )
                is_other_project_namespace = bool(
                    namespace_root
                    and table_name.startswith(namespace_root)
                    and not table_name.startswith(f"{namespace}_")
                )
                if not table_name.startswith(f"{namespace}_") and not is_other_project_namespace:
                    legacy_create_tables.append((path.name, table_name))
        if legacy_create_tables:
            affected = ", ".join(
                f"{filename}:{table}" for filename, table in legacy_create_tables[:5]
            )
            parser.error(
                "local migration files contain pre-namespace table names "
                f"({affected}); they cannot be replayed safely in a shared database. "
                "Review the legacy schema, then use `python lenora.py delete_migrations` "
                "to clear this project's migration history and generate a namespaced baseline. "
                "Tables without this project's namespace and the shared alembic_version "
                "table will remain untouched."
            )
    with engine.connect() as connection:
        inspector = inspect(connection)
        known_project_tables = set(Model.metadata.tables)
        owned_tables = {
            name for name in inspector.get_table_names()
            if namespace and name.startswith(f"{namespace}_") and name != version_table
        }
        orphaned_tables = owned_tables - known_project_tables
        owned_views = {
            name for name in inspector.get_view_names()
            if namespace and name.startswith(f"{namespace}_")
        }
    if args.command == "repair-migrations":
        # A repair rebases only migration metadata. Keep every application
        # table, view, and row; autogenerate a new revision against the live
        # schema below so the resulting migration contains only forward diffs.
        revisions.mkdir(parents=True, exist_ok=True)
        with engine.begin() as connection:
            if version_table in inspect(connection).get_table_names():
                quoted_version = connection.dialect.identifier_preparer.quote(version_table)
                connection.exec_driver_sql(f"DROP TABLE {quoted_version}")
        for path in revisions.glob("*.py"):
            if path.name != "__init__.py":
                path.unlink()
        logger.info(
            "Reset local migration revisions and the project Alembic version table; application data was preserved."
        )
    if args.command in {"migration", "migrate"}:
        if args.command == "migration" and args.dry_run:
            for orphan_name in sorted(orphaned_tables | owned_views):
                print(f"ORPHAN (requires confirmation on migration): {orphan_name}")
        else:
            confirm_project_orphans(orphaned_tables | owned_views, "database tables/views")
        if (orphaned_tables or owned_views) and not (args.command == "migration" and args.dry_run):
            dialect = engine.dialect.name
            quote = engine.dialect.identifier_preparer.quote
            with engine.connect() as connection:
                if dialect == "mysql":
                    connection.exec_driver_sql("SET FOREIGN_KEY_CHECKS=0")
                    connection.commit()
                elif dialect == "sqlite":
                    connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
                    connection.commit()
                transaction = connection.begin()
                try:
                    for name in sorted(owned_views):
                        connection.exec_driver_sql(f"DROP VIEW {quote(name)}")
                    for name in sorted(orphaned_tables):
                        cascade = " CASCADE" if dialect == "postgresql" else ""
                        connection.exec_driver_sql(f"DROP TABLE {quote(name)}{cascade}")
                    transaction.commit()
                except Exception:
                    transaction.rollback()
                    raise
                finally:
                    if dialect == "mysql":
                        connection.exec_driver_sql("SET FOREIGN_KEY_CHECKS=1")
                        connection.commit()
                    elif dialect == "sqlite":
                        connection.exec_driver_sql("PRAGMA foreign_keys=ON")
                        connection.commit()
    if args.command == "delete_migrations":
        print("Project tables/views selected for deletion:")
        for name in sorted(owned_tables | owned_views):
            print(f"  - {name}")
        if version_table in inspect(engine).get_table_names():
            print(f"  - {version_table}")
        answer = input("Delete these project tables and local migration revisions? [y/N]: ").strip().lower()
        if answer not in {"y", "yes"}:
            print("Cancelled; no tables or migration files were deleted.")
            return
        with engine.connect() as connection:
            inspector = inspect(connection)
            table_names = {
                name for name in inspector.get_table_names()
                if namespace and name.startswith(f"{namespace}_")
            }
            if version_table in inspector.get_table_names():
                table_names.add(version_table)
            view_names = {
                name for name in inspector.get_view_names()
                if namespace and name.startswith(f"{namespace}_")
            }
            dialect = connection.dialect.name
            quote = connection.dialect.identifier_preparer.quote
            if dialect == "mysql":
                connection.exec_driver_sql("SET FOREIGN_KEY_CHECKS=0")
            elif dialect == "sqlite":
                connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
            try:
                for name in sorted(view_names):
                    connection.exec_driver_sql(f"DROP VIEW {quote(name)}")
                for name in sorted(table_names):
                    cascade = " CASCADE" if dialect == "postgresql" else ""
                    connection.exec_driver_sql(f"DROP TABLE {quote(name)}{cascade}")
                connection.commit()
            finally:
                if dialect == "mysql":
                    connection.exec_driver_sql("SET FOREIGN_KEY_CHECKS=1")
        engine.dispose()
        for path in revisions.glob("*.py") if revisions.exists() else []:
            if path.name != "__init__.py":
                path.unlink()
        logger.info(
            "Deleted %d database tables, %d views, and local migration revisions.",
            len(table_names), len(view_names),
        )
        return

    if args.command == "background-worker":
        config.attributes["lenapi_include_background_jobs"] = True
    else:
        background_table_name = project_object_name("lenapi_background_jobs")
        with engine.connect() as connection:
            background_table_exists = background_table_name in inspect(connection).get_table_names()
        background_migration_exists = any(
            background_table_name in path.read_text(encoding="utf-8")
            for path in revisions.glob("*.py")
            if path.name != "__init__.py"
        ) if revisions.exists() else False
        config.attributes["lenapi_include_background_jobs"] = (
            background_table_exists or background_migration_exists
        )

    def include_migration_object(obj, name, type_, reflected, compare_to):
        if type_ == "table" and name == project_object_name("lenapi_background_jobs"):
            return config.attributes.get("lenapi_include_background_jobs", False)
        if type_ == "table" and namespace and not name.startswith(f"{namespace}_"):
            return False
        if type_ != "table" and namespace:
            table = getattr(obj, "table", None)
            if table is not None and not table.name.startswith(f"{namespace}_"):
                return False
        if type_ == "unique_constraint" and not reflected:
            table = getattr(obj, "table", None)
            columns = tuple(column.name for column in getattr(obj, "columns", ()))
            if table is not None and columns:
                try:
                    existing = inspect(engine).get_unique_constraints(table.name)
                except Exception:
                    existing = ()
                if any(
                    not item.get("name") and tuple(item.get("column_names") or ()) == columns
                    for item in existing
                ):
                    return False
        return True

    if args.command == "migration" and args.dry_run:
        with engine.connect() as connection:
            differences = compare_metadata(
                MigrationContext.configure(
                    connection,
                    opts={
                        "compare_type": True,
                        "include_object": include_migration_object,
                        "version_table": version_table,
                    },
                ),
                Model.metadata,
            )
        if differences:
            print("Schema changes to review (dry run; nothing was applied):")
            for difference in differences:
                operation = str(difference[0]).replace("_", " ")
                names = []
                for item in difference[1:]:
                    name = getattr(item, "name", None)
                    if isinstance(name, str):
                        names.append(name)
                    elif isinstance(item, str):
                        names.append(item)
                suffix = " " + ".".join(names[-2:]) if names else ""
                print(f"  - {operation}{suffix}")
        else:
            print("No schema changes detected; nothing was applied.")
        engine.dispose()
        return

    if args.command == "showmigrations":
        local_revisions = []
        for path in sorted(revisions.glob("*.py")):
            if path.name == "__init__.py":
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                values = {}
                for node in tree.body:
                    if isinstance(node, ast.Assign):
                        targets = node.targets
                    elif isinstance(node, ast.AnnAssign):
                        targets = [node.target]
                    else:
                        continue
                    for target in targets:
                        if isinstance(target, ast.Name) and target.id in {"revision", "down_revision"}:
                            values[target.id] = ast.literal_eval(node.value)
                revision_id = values.get("revision")
                if revision_id:
                    doc = ast.get_docstring(tree) or path.stem
                    parents = values.get("down_revision")
                    local_revisions.append((str(revision_id), parents, doc, path.name))
            except (SyntaxError, ValueError) as exc:
                logger.warning("Could not read migration metadata from %s: %s", path.name, exc)
        with engine.connect() as connection:
            current_heads = set(MigrationContext.configure(
                connection, opts={"version_table": version_table}
            ).get_current_heads())
        known_ids = {revision_id for revision_id, _, _, _ in local_revisions}
        parent_map = {revision_id: parents for revision_id, parents, _, _ in local_revisions}
        applied = set()
        for current in current_heads & known_ids:
            pending = [current]
            while pending:
                revision_id = pending.pop()
                if revision_id in applied or revision_id not in parent_map:
                    continue
                applied.add(revision_id)
                parents = parent_map[revision_id]
                if parents is None:
                    continue
                pending.extend(parents if isinstance(parents, (tuple, list, set)) else [parents])
        if not local_revisions:
            print("No local migration revisions.")
        for revision_id, parents, doc, filename in local_revisions:
            state = "[X]" if revision_id in applied else "[ ]"
            parent_text = ", ".join(parents) if isinstance(parents, (tuple, list, set)) else (parents or "base")
            print(f"{state} {revision_id} {doc} (down: {parent_text}; {filename})")
        missing_parents = set()
        for revision_id, parents, _, _ in local_revisions:
            if parents is None:
                continue
            parent_ids = parents if isinstance(parents, (tuple, list, set)) else [parents]
            missing_parents.update(parent for parent in parent_ids if parent not in known_ids)
        for missing in sorted(missing_parents):
            print(f"[!] {missing} (referenced by a local migration but its file is missing)")
        for unknown in sorted(current_heads - known_ids):
            print(f"[!] {unknown} (database references a revision missing from migrations/versions)")
        if not current_heads:
            print("Database migration state: no revision recorded.")
        elif current_heads <= known_ids:
            print("Database migration state: " + ", ".join(sorted(current_heads)))
        return

    if args.command == "clear_migrations":
        with engine.connect() as connection:
            table_names = set(inspect(connection).get_table_names())
        application_tables = {
            name for name in table_names
            if namespace and name.startswith(f"{namespace}_") and name != version_table
        }
        if application_tables:
            parser.error(
                "refusing to clear migrations because the database contains application tables; "
                "use `python lenora.py repair-migrations` to rebuild migration history while preserving application tables and data"
            )
        if version_table in table_names:
            with engine.begin() as connection:
                quoted = connection.dialect.identifier_preparer.quote(version_table)
                connection.exec_driver_sql(f"DROP TABLE {quoted}")
        if revisions.exists():
            for path in revisions.glob("*.py"):
                if path.name != "__init__.py":
                    path.unlink()
        logger.info("Cleared migration files and database history; no application tables existed.")
        return

    schema_generation = args.command in {"migration", "background-worker", "repair-migrations"}
    if schema_generation:
        existing_revisions = [
            path for path in revisions.glob("*.py") if path.name != "__init__.py"
        ]
        revisions_before_autogenerate = {path.resolve() for path in existing_revisions}
        # Repair autogeneration must compare against the real database even
        # for SQLite. The normal initial-migration path uses an empty temporary
        # database to generate a create-all baseline, which would overwrite
        # the meaning of an existing schema during repair.
        config.attributes["lenapi_initial_revision"] = (
            not existing_revisions and args.command != "repair-migrations"
        )

        script = ScriptDirectory.from_config(config)

        # Also inspect already-generated local revisions. A developer may run
        # `migrate` after an unsafe revision was created by an older LenAPI
        # version, so checking only the current metadata diff would be too late.
        unsafe_revision_additions = []
        if revisions.exists():
            with engine.connect() as connection:
                inspector = inspect(connection)
                for path in sorted(revisions.glob("*.py")):
                    if path.name == "__init__.py":
                        continue
                    try:
                        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                    except (OSError, SyntaxError):
                        continue

                    unique_columns = set()
                    add_column_calls = []
                    for node in ast.walk(tree):
                        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                            continue
                        owner = node.func.value
                        if not isinstance(owner, ast.Name) or owner.id != "op":
                            continue
                        if node.func.attr == "create_unique_constraint" and len(node.args) >= 3:
                            try:
                                unique_table = ast.literal_eval(node.args[1])
                                unique_names = ast.literal_eval(node.args[2])
                            except (ValueError, TypeError):
                                continue
                            if isinstance(unique_table, str) and isinstance(unique_names, (list, tuple)):
                                unique_columns.update((unique_table, name) for name in unique_names)
                        elif node.func.attr == "add_column" and len(node.args) >= 2:
                            try:
                                add_table = ast.literal_eval(node.args[0])
                                column_call = node.args[1]
                                if not isinstance(column_call, ast.Call):
                                    continue
                                column_name = ast.literal_eval(column_call.args[0])
                                keywords = {item.arg: item.value for item in column_call.keywords if item.arg}
                                nullable = ast.literal_eval(keywords.get("nullable", ast.Constant(True)))
                                has_server_default = (
                                    "server_default" in keywords
                                    and not (isinstance(keywords["server_default"], ast.Constant)
                                             and keywords["server_default"].value is None)
                                )
                            except (ValueError, TypeError, IndexError):
                                continue
                            if isinstance(add_table, str) and isinstance(column_name, str):
                                add_column_calls.append((add_table, column_name, nullable, has_server_default))

                    for table_name, column_name, nullable, has_server_default in add_column_calls:
                        if nullable or table_name not in inspector.get_table_names():
                            continue
                        existing_columns = {
                            item["name"] for item in inspector.get_columns(table_name)
                        }
                        if column_name in existing_columns:
                            continue
                        reflected = Table(
                            table_name, MetaData(), autoload_with=connection
                        )
                        first_column = next(iter(reflected.columns), None)
                        if first_column is None or connection.execute(
                            select(first_column).select_from(reflected).limit(1)
                        ).first() is None:
                            continue
                        is_unique = (table_name, column_name) in unique_columns
                        if has_server_default and not is_unique:
                            continue
                        unsafe_revision_additions.append(
                            (path.name, table_name, column_name, is_unique)
                        )

        if unsafe_revision_additions:
            details = "; ".join(
                f"{migration}: {table_name}.{column_name}"
                + (" (unique)" if is_unique else "")
                for migration, table_name, column_name, is_unique in unsafe_revision_additions
            )
            parser.error(
                "a local migration cannot safely add a NOT NULL column to a populated "
                f"table: {details}. Edit the migration to add it nullable, backfill valid "
                "values, then enforce NOT NULL (and uniqueness if needed); or provide a "
                "suitable server_default for a non-unique column."
            )

        if existing_revisions and not (args.command == "migration" and args.dry_run):
            with engine.connect() as connection:
                database_tables = set(inspect(connection).get_table_names())
                project_tables = {
                    name for name in database_tables
                    if namespace and name.startswith(f"{namespace}_") and name != version_table
                }
                has_project_version = version_table in database_tables
            if not project_tables and not has_project_version and engine.dialect.name != "sqlite":
                command.upgrade(config, script.get_current_head())

        # Adopt a matching pre-versioned SQLite schema without recreating data.
        if existing_revisions and engine.dialect.name == "sqlite" and not (args.command == "migration" and args.dry_run):
            with engine.connect() as connection:
                table_names = set(inspect(connection).get_table_names())
                has_version = version_table in table_names
                if has_version:
                    quoted_version = connection.dialect.identifier_preparer.quote(version_table)
                    has_version = connection.exec_driver_sql(
                        f"SELECT version_num FROM {quoted_version} LIMIT 1"
                    ).first() is not None
                project_tables = {
                    name for name in table_names
                    if namespace and name.startswith(f"{namespace}_") and name != version_table
                }
            if not has_version:
                existing_head = script.get_current_head()
                if not project_tables:
                    command.upgrade(config, existing_head)
                else:
                    temporary_engine = create_engine("sqlite://")
                    try:
                        with temporary_engine.connect() as temporary_connection:
                            config.attributes["connection"] = temporary_connection
                            command.upgrade(config, existing_head)
                            config.attributes.pop("connection", None)
                            expected_schema = MetaData()
                            expected_schema.reflect(bind=temporary_connection)
                        reflected_version = expected_schema.tables.get(version_table)
                        if reflected_version is not None:
                            expected_schema.remove(reflected_version)
                        with engine.connect() as connection:
                            differences = compare_metadata(
                                MigrationContext.configure(
                                    connection,
                                    opts={"compare_type": True, "include_object": include_migration_object,
                                          "version_table": version_table},
                                ),
                                expected_schema,
                            )
                        if differences:
                            parser.error(
                                "existing project schema does not match its recorded migration history; "
                                "review it before migrating"
                            )
                        command.stamp(config, existing_head)
                        logger.info("Existing project schema matches its migration history; preserving data.")
                    finally:
                        config.attributes.pop("connection", None)
                        temporary_engine.dispose()

        def skip_empty_revision(migration_context, revision, directives):
            if args.command == "repair-migrations":
                # Preserve existing database data: an autogenerate diff must
                # never remove a table or column simply because its model was
                # removed or renamed. Keep the remaining forward changes.
                from alembic.operations import ops

                def keep_data_operations(container):
                    kept = []
                    for operation in container.ops:
                        if isinstance(operation, (ops.DropTableOp, ops.DropColumnOp)):
                            preserved_name = getattr(operation, "table_name", "table")
                            if isinstance(operation, ops.DropColumnOp):
                                preserved_name = f"{preserved_name}.{operation.column_name}"
                            logger.warning(
                                "Keeping existing database data in %s; model removal was not applied.",
                                preserved_name,
                            )
                            continue
                        nested = getattr(operation, "ops", None)
                        if nested is not None:
                            keep_data_operations(operation)
                        kept.append(operation)
                    container.ops = kept

                for directive in directives or ():
                    for upgrade_ops in directive.upgrade_ops_list:
                        keep_data_operations(upgrade_ops)
                # Unlike an ordinary migration, an empty repair revision is
                # useful: it records the new baseline after a history reset.
                return
            if directives and directives[0].upgrade_ops.is_empty():
                directives.clear()

        # Alembic can emit ADD COLUMN ... NOT NULL for a populated table even
        # though the database has no value to put in existing rows. Stop before
        # writing that unusable revision. A Python-side default is not enough:
        # the database migration itself needs a server default or a backfill.
        with engine.connect() as connection:
            migration_context = MigrationContext.configure(
                connection,
                opts={
                    "compare_type": True,
                    "include_object": include_migration_object,
                    "version_table": version_table,
                },
            )
            differences = compare_metadata(migration_context, Model.metadata)
            inspector = inspect(connection)
            unsafe_additions = []
            for difference in differences:
                if not isinstance(difference, tuple) or len(difference) < 4:
                    continue
                if difference[0] != "add_column":
                    continue
                _, schema, table_name, column = difference[:4]
                if column.nullable:
                    continue
                if table_name not in inspector.get_table_names(schema=schema):
                    continue

                reflected = Table(
                    table_name,
                    MetaData(),
                    schema=schema,
                    autoload_with=connection,
                )
                first_column = next(iter(reflected.columns), None)
                if first_column is None:
                    continue
                has_rows = connection.execute(
                    select(first_column).select_from(reflected).limit(1)
                ).first() is not None
                if not has_rows:
                    continue

                is_unique = bool(column.unique) or any(
                    constraint.__class__.__name__ == "UniqueConstraint"
                    and column.name in {item.name for item in constraint.columns}
                    for constraint in column.table.constraints
                )
                # A constant server default may satisfy NOT NULL but still
                # violate a new UNIQUE constraint for every pre-existing row.
                if column.server_default is not None and not is_unique:
                    continue
                unsafe_additions.append((table_name, column.name, is_unique))

        if unsafe_additions:
            details = "; ".join(
                f"{table_name}.{column_name}"
                + (" (unique; each existing row needs a distinct value)" if is_unique else "")
                for table_name, column_name, is_unique in unsafe_additions
            )
            parser.error(
                "cannot safely add this NOT NULL column to a populated table: "
                f"{details}. Add the field as nullable, migrate and backfill valid values, "
                "then make it NOT NULL in a later migration; or provide a suitable "
                "server_default for a non-unique column. For unique columns, backfill a "
                "different value for every existing row before adding the unique constraint."
            )

        command.revision(
            config,
            message=args.message,
            autogenerate=True,
            process_revision_directives=skip_empty_revision,
        )
        revisions_after_autogenerate = {
            path.resolve()
            for path in revisions.glob("*.py")
            if path.name != "__init__.py"
        }
        if revisions_after_autogenerate == revisions_before_autogenerate:
            logger.info("No new migration detected; database was not migrated.")
            if args.command == "background-worker":
                _run_registered_background_worker(module_name, app)
            return

    # `migration` generates then applies; `migrate` only applies revisions already created.
    if not any(path.name != "__init__.py" for path in revisions.glob("*.py")):
        if args.command == "migrate":
            parser.error("no migration revisions found; run `python lenora.py migration` first")
        logger.info("No schema changes detected.")
        return

    # When adopting a pre-migration SQLite file, recognize the earlier
    # pluralized table name and rename it without dropping its existing rows.
    if schema_generation:
        with engine.begin() as connection:
            inspector = inspect(connection)
            existing = set(inspector.get_table_names())
            if version_table not in existing and connection.dialect.name == "sqlite":
                quote = connection.dialect.identifier_preparer.quote
                for table_name, table in Model.metadata.tables.items():
                    old_name = project_object_name(f"{table_name}s")
                    if table_name not in existing and old_name in existing:
                        old_columns = {column["name"] for column in inspector.get_columns(old_name)}
                        if old_columns == set(table.columns.keys()):
                            connection.execute(text(f"ALTER TABLE {quote(old_name)} RENAME TO {quote(table_name)}"))
                            existing.remove(old_name)
                            existing.add(table_name)

    mark_existing_schema = False
    with engine.connect() as connection:
        table_names = set(inspect(connection).get_table_names())
        existing_tables = {
            name for name in table_names
            if namespace and name.startswith(f"{namespace}_") and name != version_table
        }
        if (
            existing_tables
            and version_table not in table_names
            and args.command != "repair-migrations"
        ):
            differences = compare_metadata(
                MigrationContext.configure(
                    connection,
                    opts={"compare_type": True, "include_object": include_migration_object,
                          "version_table": version_table},
                ),
                Model.metadata,
            )
            if differences:
                parser.error("existing database schema differs from models; review it before applying the initial migration")
            mark_existing_schema = True
    if mark_existing_schema:
        command.stamp(config, "head")
        logger.info("Existing database matches the models; migration history initialized without changing its data.")

    # `migrate` applies existing files without running autogeneration. Protect
    # that path too, including migrations produced before this safeguard existed.
    if args.command == "migrate":
        unsafe_pending = []
        with engine.connect() as connection:
            inspector = inspect(connection)
            for path in sorted(revisions.glob("*.py")):
                if path.name == "__init__.py":
                    continue
                try:
                    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                except (OSError, SyntaxError):
                    continue
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                        continue
                    if not isinstance(node.func.value, ast.Name) or node.func.value.id != "op":
                        continue
                    if node.func.attr != "add_column" or len(node.args) < 2:
                        continue
                    try:
                        table_name = ast.literal_eval(node.args[0])
                        column_call = node.args[1]
                        if not isinstance(column_call, ast.Call) or not column_call.args:
                            continue
                        column_name = ast.literal_eval(column_call.args[0])
                        keywords = {item.arg: item.value for item in column_call.keywords if item.arg}
                        nullable = ast.literal_eval(keywords.get("nullable", ast.Constant(True)))
                        server_default = keywords.get("server_default")
                        has_server_default = (
                            server_default is not None
                            and not (isinstance(server_default, ast.Constant)
                                     and server_default.value is None)
                        )
                    except (ValueError, TypeError, IndexError):
                        continue
                    if nullable or has_server_default or not isinstance(table_name, str):
                        continue
                    if table_name not in inspector.get_table_names():
                        continue
                    if column_name in {item["name"] for item in inspector.get_columns(table_name)}:
                        continue
                    reflected = Table(table_name, MetaData(), autoload_with=connection)
                    first_column = next(iter(reflected.columns), None)
                    if first_column is not None and connection.execute(
                        select(first_column).select_from(reflected).limit(1)
                    ).first() is not None:
                        unsafe_pending.append(f"{path.name}: {table_name}.{column_name}")
        if unsafe_pending:
            parser.error(
                "refusing to apply a migration that adds a NOT NULL column without a "
                "server default to a populated table: " + "; ".join(unsafe_pending)
                + ". Edit the migration to add the column as nullable, backfill valid "
                "values, and then enforce NOT NULL in a later migration."
            )

    script = ScriptDirectory.from_config(config)
    with engine.connect() as connection:
        current_heads = set(MigrationContext.configure(
            connection, opts={"version_table": version_table}
        ).get_current_heads())
    expected_heads = set(script.get_heads())
    if current_heads == expected_heads:
        logger.info("Database is already up to date; no migrations applied.")
        if args.command == "background-worker":
            _run_registered_background_worker(module_name, app)
        return
    command.upgrade(config, "head")
    if args.command == "background-worker":
        _run_registered_background_worker(module_name, app)


def main() -> None:
    """Run the CLI and print an explicit result for migration commands."""
    command_name = sys.argv[1] if len(sys.argv) > 1 else None
    is_migration = command_name in {"migration", "migrate", "background-worker", "showmigrations", "repair-migrations", "clear_migrations", "delete_migrations", "apikey"}
    if is_migration:
        logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        _main()
    except SystemExit as exc:
        if is_migration and exc.code not in (None, 0):
            logger.error("Migration failed: exit status %s", exc.code)
        raise
    except Exception as exc:
        if is_migration:
            logger.error("Migration failed: %s", str(exc) or "unknown error")
        raise
    else:
        if is_migration:
            logger.info("Migration successful.")
