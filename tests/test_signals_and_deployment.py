import asyncio
import sys
from types import SimpleNamespace

import pytest

from lenapi import AsyncDatabase, Database, Model, StringField, signals, transaction
from lenapi.models import reset_current_session, set_current_session
from lenapi.cli import _deployment_config_findings


class SignalSyncRecord(Model):
    value = StringField(max_length=80)


class SignalAsyncRecord(Model):
    value = StringField(max_length=80)


def test_sync_model_signals_and_on_commit_commit_and_rollback():
    database = Database("sqlite://")
    SignalSyncRecord.__table__.create(database.engine)
    events = []

    def saved(sender, instance, created, **kwargs):
        events.append(("saved", sender, instance.value, created))

    signals.post_save.connect(saved, sender=SignalSyncRecord)
    try:
        with transaction.atomic(database):
            record = SignalSyncRecord.create(value="committed")
            transaction.on_commit(events.append, ("committed", record.value))
            assert not any(event[0] == "committed" for event in events)

        assert events == [
            ("saved", SignalSyncRecord, "committed", True),
            ("committed", "committed"),
        ]

        with pytest.raises(RuntimeError, match="rollback"):
            with transaction.atomic(database):
                SignalSyncRecord.create(value="rolled back")
                transaction.on_commit(events.append, ("must not run",))
                raise RuntimeError("rollback")

        assert not any(event[0] == "must not run" for event in events)

        session = database.session()
        session_token = set_current_session(session)
        try:
            record = SignalSyncRecord.get(value="committed").get()
            record.value = "updated"
            record.save()
        finally:
            reset_current_session(session_token)
            session.close()
        assert events[-1] == ("saved", SignalSyncRecord, "updated", False)
    finally:
        signals.post_save.disconnect(saved, sender=SignalSyncRecord)
        database.close()


def test_nested_atomic_commit_callbacks_wait_for_outer_commit():
    database = Database("sqlite://")
    callbacks = []
    try:
        with transaction.atomic(database):
            transaction.on_commit(callbacks.append, "outer-before")
            with pytest.raises(ValueError, match="savepoint"):
                with transaction.atomic(database):
                    transaction.on_commit(callbacks.append, "rolled-back-savepoint")
                    raise ValueError("savepoint")
            assert callbacks == []
            with transaction.atomic(database):
                transaction.on_commit(callbacks.append, "committed-savepoint")
            assert callbacks == []
        assert callbacks == ["outer-before", "committed-savepoint"]
    finally:
        database.close()


def test_async_model_signals_and_on_commit_commit_and_rollback():
    async def run():
        database = AsyncDatabase("sqlite+aiosqlite:///:memory:")
        async with database.engine.begin() as connection:
            await connection.run_sync(SignalAsyncRecord.__table__.create)
        events = []

        async def saved(sender, instance, created, **kwargs):
            events.append(("saved", sender, instance.value, created))

        async def callback(value):
            events.append(("committed", value))

        signals.post_save.connect(saved, sender=SignalAsyncRecord)
        try:
            async with transaction.atomic(database):
                record = await SignalAsyncRecord.acreate(value="async committed")
                transaction.on_commit(callback, record.value)
                assert not any(event[0] == "committed" for event in events)

            assert events == [
                ("saved", SignalAsyncRecord, "async committed", True),
                ("committed", "async committed"),
            ]

            with pytest.raises(RuntimeError, match="rollback"):
                async with transaction.atomic(database):
                    await SignalAsyncRecord.acreate(value="async rolled back")
                    transaction.on_commit(callback, "must not run")
                    raise RuntimeError("rollback")

            assert not any(event == ("committed", "must not run") for event in events)
        finally:
            signals.post_save.disconnect(saved, sender=SignalAsyncRecord)
            await database.close()

    asyncio.run(run())


def test_deployment_configuration_check_reports_unsafe_values_without_printing_secrets():
    secret = "unsafe-secret-value"
    settings = SimpleNamespace(
        DEBUG=True,
        SECRET_KEY=secret,
        TOKEN={"SECRET_KEY": secret},
        AUTHENTICATION="api_key",
        API_KEY="short",
        SECURITY_STORAGE="memory",
        CACHE_BACKEND="memory",
        DATABASE_TYPE="postgresql",
        DATABASE_URL="sqlite:///app.db",
        ADMIN_ENABLED=True,
        ADMIN_COOKIE_SECURE=False,
    )

    findings = _deployment_config_findings(settings, deploy=True)
    messages = "\n".join(message for _level, message in findings)

    assert {level for level, _message in findings} == {"ERROR", "WARNING"}
    assert "DEBUG must be False" in messages
    assert "DATABASE_URL scheme does not match" in messages
    assert "SECURITY_STORAGE=memory" in messages
    assert "ADMIN_COOKIE_SECURE" in messages
    assert secret not in messages


def test_deployment_configuration_check_accepts_production_settings():
    settings = SimpleNamespace(
        DEBUG=False,
        SECRET_KEY="s" * 48,
        TOKEN={"SECRET_KEY": "s" * 48},
        AUTHENTICATION="jwt",
        SECURITY_STORAGE="database",
        CACHE_BACKEND="redis",
        DATABASE_TYPE="postgresql",
        DATABASE_URL="postgresql://user:password@db.example.test/app",
        REDIS_URL="rediss://cache.example.test:6379/0",
        ADMIN_ENABLED=True,
        ADMIN_COOKIE_SECURE=True,
    )

    assert _deployment_config_findings(settings, deploy=True) == []


def test_cli_check_deploy_reports_errors_without_exposing_settings_secrets(
    tmp_path, monkeypatch, capsys
):
    from lenapi import cli

    secret = "production-secret-must-not-be-printed"
    settings = SimpleNamespace(
        DEBUG=True,
        SECRET_KEY=secret,
        TOKEN={"SECRET_KEY": secret},
        DATABASE_TYPE="postgresql",
        DATABASE_URL="postgresql://db-user:db-password@localhost/example",
        SECURITY_STORAGE="memory",
        CACHE_BACKEND="memory",
    )
    (tmp_path / "lenora.py").write_text("# test project launcher\n", encoding="utf-8")
    (tmp_path / "settings.py").write_text("# provided by monkeypatch\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["lenora.py", "check", "--deploy"])
    monkeypatch.setitem(sys.modules, "settings", settings)

    with pytest.raises(SystemExit) as exc_info:
        cli._main()

    output = capsys.readouterr().out
    assert exc_info.value.code == 1
    assert "DEBUG must be False" in output
    assert "SECURITY_STORAGE=memory" in output
    assert secret not in output
    assert "db-password" not in output


def test_cli_check_deploy_passes_valid_project_settings(tmp_path, monkeypatch, capsys):
    from lenapi import cli

    settings = SimpleNamespace(
        DEBUG=False,
        SECRET_KEY="s" * 48,
        TOKEN={"SECRET_KEY": "s" * 48},
        DATABASE_TYPE="postgresql",
        DATABASE_URL="postgresql://user:password@db.example.test/app",
        SECURITY_STORAGE="database",
        CACHE_BACKEND="redis",
        REDIS_URL="rediss://cache.example.test:6379/0",
        ADMIN_ENABLED=True,
        ADMIN_COOKIE_SECURE=True,
    )
    (tmp_path / "lenora.py").write_text("# test project launcher\n", encoding="utf-8")
    (tmp_path / "settings.py").write_text("# provided by monkeypatch\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["lenora.py", "check", "--deploy"])
    monkeypatch.setitem(sys.modules, "settings", settings)

    cli._main()

    assert capsys.readouterr().out.strip() == "Deployment configuration check passed."
