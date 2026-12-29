"""Project identity, namespaced database objects, and optional ASGI mounting."""

import os
import hashlib
from pathlib import Path
import subprocess
import sys

import pytest

from lenapi import Application


ROOT = Path(__file__).resolve().parents[1]


def test_namespaced_models_and_mongodb_collections_are_project_scoped():
    source = r'''
from lenapi import model
from lenapi.mongodb import MongoDocument

class NamespaceParent(model.Model):
    value = model.StringField(max_length=20)

class NamespaceChild(model.Model):
    parent_id = model.ForeignKeyField("namespaceparent.id")
    links = model.ManyToManyField(NamespaceParent)

class NamespaceNote(MongoDocument):
    collection_name = "note"
    body: str

assert NamespaceParent.__table__.name == "workspace_alpha_namespaceparent"
assert NamespaceChild.__table__.name == "workspace_alpha_namespacechild"
assert NamespaceChild.__table__.c.parent_id.foreign_keys.pop().target_fullname == "workspace_alpha_namespaceparent.id"
assert NamespaceChild.links.property.secondary.name == "workspace_alpha_namespacechild_links"
assert NamespaceNote._collection_name() == "workspace_alpha_note"
'''
    env = os.environ.copy()
    env["LENAPI_PROJECT_NAMESPACE"] = "workspace_alpha"
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-c", source],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_startproject_rejects_reserved_framework_name(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-c", "from lenapi.cli import main; main()", "startproject", "lenora"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "reserved for the LenAPI framework" in result.stderr
    assert not (tmp_path / "lenora").exists()


def test_generated_project_uses_namespaced_tables_and_requires_orphan_confirmation(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    created = subprocess.run(
        [sys.executable, "-c", "from lenapi.cli import main; main()", "startproject", "demo"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert created.returncode == 0, created.stdout + created.stderr
    project_dir = tmp_path / "demo"
    assert (project_dir / "settings.py").is_file()
    assert "PROJECT_NAME = \"demo\"" in (project_dir / "settings.py").read_text()

    migrated = subprocess.run(
        [sys.executable, "lenora.py", "migration"],
        cwd=project_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert migrated.returncode == 0, migrated.stdout + migrated.stderr

    import sqlite3

    database_path = project_dir / "lenapi.db"
    legacy_revision = project_dir / "migrations" / "versions" / "legacy_revision.py"
    legacy_revision.write_text("from alembic import op\n\ndef upgrade():\n    op.create_table('legacy_table')\n")
    cleanup_declined = subprocess.run(
        [sys.executable, "lenora.py", "delete_migrations"],
        cwd=project_dir,
        env=env,
        input="n\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert cleanup_declined.returncode == 0, cleanup_declined.stdout + cleanup_declined.stderr
    assert "Cancelled" in cleanup_declined.stdout
    assert legacy_revision.is_file()
    legacy_revision.unlink()

    namespace = f"{tmp_path.name.lower()}_demo"
    if len(namespace) > 30:
        namespace = f"{namespace[:21].rstrip('_')}_{hashlib.sha256(namespace.encode()).hexdigest()[:8]}"
    with sqlite3.connect(database_path) as connection:
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        assert f"{namespace}_user" in tables
        assert f"{namespace}_admin_user" in tables
        assert f"{namespace}_alembic_version" in tables
        connection.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
        connection.execute("INSERT INTO alembic_version VALUES ('other_project_revision')")

    isolated_migrate = subprocess.run(
        [sys.executable, "lenora.py", "migrate"],
        cwd=project_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert isolated_migrate.returncode == 0, isolated_migrate.stdout + isolated_migrate.stderr
    with sqlite3.connect(database_path) as connection:
        assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "other_project_revision"
        connection.execute(f'CREATE TABLE "{namespace}_orphan" (id INTEGER PRIMARY KEY)')

    declined = subprocess.run(
        [sys.executable, "lenora.py", "migration"],
        cwd=project_dir,
        env=env,
        input="n\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert declined.returncode != 0
    assert f"{namespace}_orphan" in declined.stdout
    with sqlite3.connect(database_path) as connection:
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (f"{namespace}_orphan",),
        ).fetchone()

    confirmed = subprocess.run(
        [sys.executable, "lenora.py", "migration"],
        cwd=project_dir,
        env=env,
        input="y\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert confirmed.returncode == 0, confirmed.stdout + confirmed.stderr
    with sqlite3.connect(database_path) as connection:
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (f"{namespace}_orphan",),
        ).fetchone() is None


def test_generated_project_imports_with_uvicorn_before_model_declarations(tmp_path):
    env = os.environ.copy()
    env.pop("LENAPI_PROJECT_NAME", None)
    env.pop("LENAPI_PROJECT_NAMESPACE", None)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    created = subprocess.run(
        [sys.executable, "-c", "from lenapi.cli import main; main()", "startproject", "demo"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert created.returncode == 0, created.stdout + created.stderr

    project_dir = tmp_path / "demo"
    models_path = project_dir / "app" / "models.py"
    with models_path.open("a", encoding="utf-8") as models_file:
        models_file.write(
            "\nfrom lenapi import model\n"
            "class UvicornNamespaceProbe(model.Model):\n"
            "    value = model.StringField(max_length=20)\n"
        )

    direct_import = subprocess.run(
        [
            sys.executable,
            "-c",
            "from uvicorn.importer import import_from_string\n"
            "app = import_from_string('main:app')\n"
            "from app.models import UvicornNamespaceProbe\n"
            "assert UvicornNamespaceProbe.__table__.name == "
            "f'{app.project_namespace}_uvicornnamespaceprobe'\n"
            "assert app.project_name == 'demo'\n",
        ],
        cwd=project_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert direct_import.returncode == 0, direct_import.stdout + direct_import.stderr


def test_project_settings_identity_matches_project_directory(tmp_path, monkeypatch):
    monkeypatch.delenv("LENAPI_PROJECT_NAME", raising=False)
    monkeypatch.delenv("LENAPI_PROJECT_NAMESPACE", raising=False)
    project_dir = tmp_path / "demo"
    project_dir.mkdir()
    from lenapi.project import configure_project_from_settings

    settings = type("Settings", (), {
        "PROJECT_NAME": "demo",
        "PROJECT_NAMESPACE": "workspace_demo",
    })
    assert configure_project_from_settings(settings, project_dir) == "workspace_demo"
    with pytest.raises(RuntimeError, match="Project identity mismatch"):
        configure_project_from_settings(
            type("Settings", (), {
                "PROJECT_NAME": "other",
                "PROJECT_NAMESPACE": "workspace_demo",
            }),
            project_dir,
        )


def test_mount_routes_docs_and_openapi_under_custom_project_prefix():
    import asyncio
    root = Application(database=False)
    child = Application(database=False)
    child.project_name = "games"

    @child.get("/health")
    def health():
        return {"project": "games"}

    root.mount("/gamer", child)
    import httpx

    async def fetch():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=root), base_url="http://test"
        ) as client:
            response = await client.get("/gamer/health")
            docs = await client.get("/gamer/docs/")
            schema = await client.get("/gamer/openapi.json")
            return response, docs, schema

    response, docs, schema = asyncio.run(fetch())

    assert response.status_code == 200
    assert response.json() == {"project": "games"}
    assert docs.status_code == 200
    assert "/gamer/openapi.json" in docs.text
    assert schema.status_code == 200
    assert schema.json()["servers"] == [{"url": "/gamer"}]


def test_mount_allows_prefix_to_differ_from_project_name():
    root = Application(database=False)
    child = Application(database=False)
    child.project_name = "games"
    root.mount("/gamer", child)
    assert root._mounted_apps["/gamer"] is child


def test_generated_lenapi_apps_mount_with_independent_settings(tmp_path):
    env = os.environ.copy()
    env.pop("LENAPI_PROJECT_NAME", None)
    env.pop("LENAPI_PROJECT_NAMESPACE", None)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    for name in ("win", "games"):
        subprocess.run(
            [sys.executable, "-c", "from lenapi.cli import main; main()", "startproject", name],
            cwd=tmp_path, env=env, capture_output=True, text=True, check=True,
        )
        project = tmp_path / name
        settings = project / "settings.py"
        settings.write_text(settings.read_text().replace('API_TITLE = "lenApp"', f'API_TITLE = "{name}"'))
        (project / "app" / "models.py").write_text(
            "from lenapi import model\n"
            "class Probe(model.Model):\n"
            "    value = model.StringField(max_length=20)\n"
        )
        with (project / "main.py").open("a") as main_file:
            main_file.write(
                "\nif __package__:\n"
                "    from .app.models import Probe\n"
                "else:\n"
                "    from app.models import Probe\n"
                "from lenapi.project import project_namespace\n"
                "@app.get('/probe')\n"
                "def probe():\n"
                "    return {'name': app.project_name, 'namespace': project_namespace(), "
                "'table': Probe.__table__.name}\n"
                "@app.post('/probe')\n"
                "async def create_probe():\n"
                "    row = await Probe.acreate(value=app.project_name)\n"
                "    return {'value': row.value}\n"
            )
            if name == "win":
                main_file.write('\napp.mount("/gamer", "games")\n')

    source = '''
import asyncio
from pathlib import Path
import httpx
from main import app
from app.models import Probe as WinProbe
from games.app.models import Probe as GamesProbe
from lenapi.cli import _mounted_app_reload_dirs

child = app._mounted_apps['/gamer']
assert app.project_name == 'win' and child.project_name == 'games'
assert app.project_namespace != child.project_namespace
assert app.database.engine.url.database != child.database.engine.url.database
WinProbe.__table__.create(app.database.engine)
GamesProbe.__table__.create(child.database.engine)
assert set(_mounted_app_reload_dirs('main:app', Path.cwd())) == {
    str(Path.cwd()), str(Path.cwd().parent / 'games')
}

async def check():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        root = (await client.get('/probe')).json()
        mounted = (await client.get('/gamer/probe')).json()
        assert root == {'name': 'win', 'namespace': app.project_namespace, 'table': app.project_namespace + '_probe'}
        assert mounted == {'name': 'games', 'namespace': child.project_namespace, 'table': child.project_namespace + '_probe'}
        assert (await client.post('/probe')).json() == {'value': 'win'}
        assert (await client.post('/gamer/probe')).json() == {'value': 'games'}
        with app.database.session_factory() as db:
            assert [row.value for row in db.query(WinProbe).all()] == ['win']
        with child.database.session_factory() as db:
            assert [row.value for row in db.query(GamesProbe).all()] == ['games']
        for path in ('/gamer/health_check/', '/gamer/docs/', '/gamer/redoc/', '/gamer/openapi.json'):
            response = await client.get(path)
            assert response.status_code == 200, (path, response.text)
        schema = (await client.get('/gamer/openapi.json')).json()
        assert schema['info']['title'] == 'games'
        assert schema['servers'] == [{'url': '/gamer'}]
        assert '/gamer/openapi.json' in (await client.get('/gamer/docs/')).text

asyncio.run(check())
'''
    result = subprocess.run(
        [sys.executable, "-c", source], cwd=tmp_path / "win", env=env,
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

    # A mounted project's configured name must match its directory.
    settings = tmp_path / "games" / "settings.py"
    settings.write_text(settings.read_text().replace('PROJECT_NAME = "games"', 'PROJECT_NAME = "different_project"'))
    rejected = subprocess.run(
        [sys.executable, "-c", "from main import app"], cwd=tmp_path / "win", env=env,
        capture_output=True, text=True, check=False,
    )
    assert rejected.returncode != 0
    assert "Project identity mismatch" in rejected.stderr
