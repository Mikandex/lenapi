"""Request parameter markers."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Body:
    """Read a JSON request body without applying a schema or validation."""


@dataclass(frozen=True)
class File:
    """Read an uploaded multipart file; ``File(...)`` marks it as required."""

    default: Any = ...
    field: Any = None

    def __post_init__(self):
        if self.field is not None:
            self.upload_directory

    @property
    def upload_directory(self) -> str | None:
        if self.field is None:
            return None
        columns = getattr(getattr(self.field, "property", None), "columns", ())
        if not columns or "upload_to" not in columns[0].info:
            raise TypeError("File field must be an ImageField, FileField or FileImageField")
        return columns[0].info["upload_to"]
