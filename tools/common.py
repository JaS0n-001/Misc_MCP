from __future__ import annotations

import json
import math
import os
import re
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional

try:
    from zoneinfo import ZoneInfo
except ImportError:
    from backports.zoneinfo import ZoneInfo  # type: ignore

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore

try:
    import tomli_w

    HAS_TOMLI_W = True
except Exception:
    tomli_w = None  # type: ignore[assignment]
    HAS_TOMLI_W = False

try:
    from dateutil import parser as date_parser

    HAS_DATEUTIL = True
except Exception:
    date_parser = None  # type: ignore[assignment]
    HAS_DATEUTIL = False


RuntimeStatusProvider = Callable[[], Dict[str, Any]]


@dataclass(frozen=True)
class ToolRegistrationContext:
    """Shared registration context for all tool modules."""

    runtime_status: RuntimeStatusProvider
    server_name: str
    server_version: str
    server_description: str
    transport: str
    host: str
    port: int
    module_keys: tuple[str, ...] = ()

    def runtime_snapshot(self) -> Dict[str, Any]:
        return self.runtime_status()


def read_env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def ok(data: Any) -> Dict[str, Any]:
    return {"ok": True, "data": data}


def err(message: str) -> Dict[str, Any]:
    return {"ok": False, "error": message}


def missing_dependency(feature: str, package: str, extra: str | None = None) -> Dict[str, Any]:
    message = f"{feature} is unavailable because `{package}` is not installed."
    if extra:
        message = f"{message} {extra}"
    return err(message)


def ensure_file(file_path: str) -> Path:
    path = Path(file_path).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"file not found: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"path is not a file: {path}")
    return path


def validate_count(count: int, min_value: int = 1, max_value: int = 1000) -> None:
    if not (min_value <= count <= max_value):
        raise ValueError(f"count must be between {min_value} and {max_value}")


def normalize_base64_padding(value: str) -> str:
    value = value.strip()
    remainder = len(value) % 4
    if remainder == 0:
        return value
    return value + ("=" * (4 - remainder))


def parse_datetime(value: str, from_tz: Optional[str]) -> datetime:
    if HAS_DATEUTIL:
        parsed = date_parser.parse(value)
    else:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=ZoneInfo(from_tz) if from_tz else timezone.utc)
    return parsed


def _toml_key(key: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return json.dumps(key, ensure_ascii=False)


def _toml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("NaN and Infinity are not supported in TOML output")
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, list):
        if any(isinstance(item, dict) for item in value):
            raise TypeError("array of tables must be handled separately")
        return "[" + ", ".join(_toml_scalar(item) for item in value) + "]"
    raise TypeError(f"unsupported TOML value type: {type(value).__name__}")


def _toml_dumps_fallback(document: Dict[str, Any]) -> str:
    if not isinstance(document, dict):
        raise TypeError("top-level TOML document must be an object")

    lines: list[str] = []

    def join_key(prefix: str | None, key: str) -> str:
        if prefix:
            return f"{prefix}.{_toml_key(key)}"
        return _toml_key(key)

    def emit_table(mapping: Dict[str, Any], prefix: str | None = None, array_table: bool = False) -> None:
        if prefix:
            lines.append(f"[[{prefix}]]" if array_table else f"[{prefix}]")

        scalar_items: list[tuple[str, Any]] = []
        child_tables: list[tuple[str, Dict[str, Any]]] = []
        array_tables: list[tuple[str, list[Dict[str, Any]]]] = []

        for key, value in mapping.items():
            if isinstance(value, dict):
                child_tables.append((key, value))
            elif isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
                array_tables.append((key, value))
            else:
                scalar_items.append((key, value))

        for key, value in scalar_items:
            lines.append(f"{_toml_key(key)} = {_toml_scalar(value)}")

        if prefix and (scalar_items or child_tables or array_tables):
            lines.append("")

        for key, value in child_tables:
            emit_table(value, join_key(prefix, key))

        for key, items in array_tables:
            child_prefix = join_key(prefix, key)
            for item in items:
                emit_table(item, child_prefix, array_table=True)

    emit_table(document)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines) + ("\n" if lines else "")


def dump_toml(document: Dict[str, Any]) -> str:
    if HAS_TOMLI_W:
        return tomli_w.dumps(document)
    return _toml_dumps_fallback(document)


def build_runtime_status_payload(
    server_name: str,
    server_description: str,
    entrypoint: str,
    dependency_sections: Iterable[Dict[str, bool]],
    feature_sections: Iterable[Dict[str, bool]],
) -> Dict[str, Any]:
    optional_dependencies: Dict[str, bool] = {}
    features: Dict[str, bool] = {}

    for section in dependency_sections:
        optional_dependencies.update(section)

    for section in feature_sections:
        features.update(section)

    return {
        "server_name": server_name,
        "description": server_description,
        "python_version": sys.version.split()[0],
        "python_executable": sys.executable,
        "entrypoint": entrypoint,
        "cwd": str(Path.cwd()),
        "host": "127.0.0.1",
        "port": read_env_int("MISC_MCP_PORT", 8000),
        "optional_dependencies": optional_dependencies,
        "features": features,
    }
