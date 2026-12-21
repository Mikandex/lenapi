"""Project bootstrap helpers used by generated LenAPI applications.

This module is deliberately outside the ``lenapi`` package so it can set the
project database namespace before importing LenAPI's model classes.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import os
import re
import sys
from pathlib import Path
from types import ModuleType


def _load_settings(project_dir: Path, package: str | None) -> ModuleType:
    if package:
        return importlib.import_module(f"{package}.settings")

    settings_path = project_dir / "settings.py"
    module_name = f"_lenapi_settings_{project_dir.name}"
    spec = importlib.util.spec_from_file_location(module_name, settings_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load project settings from {settings_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def configure_project(source_file: str, package: str | None = None):
    """Load settings and configure the project namespace before importing LenAPI."""
    project_dir = Path(source_file).resolve().parent
    settings = _load_settings(project_dir, package)
    return _configure_project_settings(settings, project_dir)


def _configure_project_settings(settings: ModuleType, project_dir: Path):
    project_name = getattr(settings, "PROJECT_NAME", None)
    if not isinstance(project_name, str) or not project_name.isidentifier():
        raise RuntimeError("settings.PROJECT_NAME must be a valid Python identifier")
    if project_name.lower() == "lenora":
        raise RuntimeError("'lenora' is reserved for the LenAPI framework")
    if project_name != project_dir.name:
        raise RuntimeError(
            f"Project identity mismatch: settings.PROJECT_NAME is {project_name!r}, "
            f"but the project directory is {project_dir.name!r}. Set PROJECT_NAME to "
            "the directory name or restore the directory name."
        )
    namespace = getattr(settings, "PROJECT_NAMESPACE", None)
    if not isinstance(namespace, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,29}", namespace.lower()):
        raise RuntimeError("settings.PROJECT_NAMESPACE must be a valid database namespace")
    os.environ["LENAPI_PROJECT_NAME"] = project_name
    os.environ["LENAPI_PROJECT_NAMESPACE"] = namespace.lower()
    return settings


def discover_project_settings(source_file: str, package: str | None = None):
    """Resolve a generated main module's own settings, including when mounted."""
    source = Path(source_file).resolve()
    if source.name != "main.py" or not (source.parent / "settings.py").is_file():
        return None
    settings = _load_settings(source.parent, package)
    if not hasattr(settings, "PROJECT_NAME") and not hasattr(settings, "PROJECT_NAMESPACE"):
        return None
    return _configure_project_settings(settings, source.parent)


def create_app(source_file: str | None = None, package: str | None = None):
    """Create a configured app and import project models under its namespace.

    Generated projects can call this without arguments from ``main.py``; the
    framework infers that module's path and package. Explicit arguments remain
    supported for applications that create the app from another module. Call
    this before importing application routers or models so Uvicorn can load
    ``main:app`` directly without the ``lenora`` launcher.
    """
    if source_file is None:
        caller = inspect.currentframe().f_back
        if caller is None or not caller.f_globals.get("__file__"):
            raise RuntimeError(
                "create_app() could not locate the calling project module; "
                "pass its __file__ and __package__ explicitly"
            )
        source_file = caller.f_globals["__file__"]
        if package is None:
            package = caller.f_globals.get("__package__")

    settings = configure_project(source_file, package)
    model_module = f"{package}.app.models" if package else "app.models"
    importlib.import_module(model_module)

    from lenapi import LENAPI

    app = LENAPI(settings=settings)
    app.project_dir = Path(source_file).resolve().parent
    return app


def load_project_app(project_dir: Path):
    """Import a sibling generated project's ``main:app`` safely."""
    project_dir = Path(project_dir).resolve()
    parent = str(project_dir.parent)
    previous_name = os.environ.get("LENAPI_PROJECT_NAME")
    previous_namespace = os.environ.get("LENAPI_PROJECT_NAMESPACE")
    sys.path.insert(0, parent)
    try:
        module = importlib.import_module(f"{project_dir.name}.main")
        if Path(module.__file__).resolve() != project_dir / "main.py":
            raise ValueError(f"Project {project_dir.name!r} resolved outside {project_dir}")
        app = getattr(module, "app", None)
        if app is None:
            raise ValueError(f"Project {project_dir.name!r} does not expose main.app")
        if getattr(app, "project_name", None) != project_dir.name:
            raise ValueError(f"Mounted app identity must match project {project_dir.name!r}")
        return app
    finally:
        if previous_name is None:
            os.environ.pop("LENAPI_PROJECT_NAME", None)
        else:
            os.environ["LENAPI_PROJECT_NAME"] = previous_name
        if previous_namespace is None:
            os.environ.pop("LENAPI_PROJECT_NAMESPACE", None)
        else:
            os.environ["LENAPI_PROJECT_NAMESPACE"] = previous_namespace
        try:
            sys.path.remove(parent)
        except ValueError:
            pass
