from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import HAS_TOMLI_W, ToolRegistrationContext, dump_toml, err, missing_dependency, ok, tomllib

try:
    import jwt

    HAS_JWT = True
except Exception:
    jwt = None  # type: ignore[assignment]
    HAS_JWT = False

try:
    import yaml

    HAS_YAML = True
except Exception:
    yaml = None  # type: ignore[assignment]
    HAS_YAML = False


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "jwt": HAS_JWT,
        "yaml": HAS_YAML,
        "tomli_w": HAS_TOMLI_W,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "jwt_decode": HAS_JWT,
        "json_yaml_convert": HAS_YAML,
        "toml_export": True,
        "data_convert": True,
        "csv_convert": True,
        "json_query": True,
    }


def _parse_json_path(path: str) -> List[object]:
    tokens: List[object] = []
    position = 0
    for match in re.finditer(r"([^\.\[\]]+)|\[(\d+)\]", path):
        if match.start() != position and path[position:match.start()] != ".":
            raise ValueError(f"invalid path near: {path[position:]}")
        position = match.end()
        if match.group(1) is not None:
            tokens.append(match.group(1))
        else:
            tokens.append(int(match.group(2)))

    if path and position != len(path):
        raise ValueError(f"invalid path near: {path[position:]}")
    return tokens


def _query_json_value(document: Any, path: str) -> Any:
    current = document
    for token in _parse_json_path(path):
        if isinstance(token, int):
            if not isinstance(current, list):
                raise KeyError(f"expected list before index [{token}]")
            current = current[token]
        else:
            if not isinstance(current, dict):
                raise KeyError(f"expected object before key `{token}`")
            current = current[token]
    return current


def register_data_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def jwt_decode(
        token: str,
        verify_signature: bool = False,
        secret: Optional[str] = None,
        algorithms: Optional[List[str]] = None,
    ) -> Dict[str, object]:
        """Decode a JWT token, with optional signature verification."""
        try:
            if not HAS_JWT:
                return missing_dependency("jwt_decode", "PyJWT", "Install `PyJWT` to enable this tool.")

            header = jwt.get_unverified_header(token)
            if verify_signature:
                if not secret:
                    return err("secret is required when verify_signature=True")
                payload = jwt.decode(token, secret, algorithms=algorithms or ["HS256"])
            else:
                payload = jwt.decode(
                    token,
                    options={
                        "verify_signature": False,
                        "verify_exp": False,
                        "verify_nbf": False,
                        "verify_iat": False,
                        "verify_aud": False,
                    },
                    algorithms=algorithms or ["HS256", "RS256", "ES256"],
                )

            return ok({"header": header, "payload": payload, "verified": verify_signature})
        except Exception as exc:
            return err(f"jwt_decode failed: {exc}")

    @mcp.tool()
    def data_convert(
        text: str,
        from_format: Literal["json", "yaml", "toml"],
        to_format: Literal["json", "yaml", "toml"],
        indent: int = 2,
    ) -> Dict[str, object]:
        """Convert data between JSON, YAML, and TOML."""
        try:
            if from_format == to_format:
                return ok({"from_format": from_format, "to_format": to_format, "result": text})

            if from_format == "json":
                obj = json.loads(text)
            elif from_format == "yaml":
                if not HAS_YAML:
                    return missing_dependency("data_convert", "PyYAML", "Install `PyYAML` to handle YAML.")
                obj = yaml.safe_load(text)
            elif from_format == "toml":
                obj = tomllib.loads(text)
            else:
                return err(f"unsupported from_format: {from_format}")

            if to_format == "json":
                result = json.dumps(obj, ensure_ascii=False, indent=indent)
            elif to_format == "yaml":
                if not HAS_YAML:
                    return missing_dependency("data_convert", "PyYAML", "Install `PyYAML` to handle YAML.")
                result = yaml.safe_dump(obj, allow_unicode=True, sort_keys=False)
            elif to_format == "toml":
                if not isinstance(obj, dict):
                    return err("TOML output requires the top-level value to be an object")
                result = dump_toml(obj)
            else:
                return err(f"unsupported to_format: {to_format}")

            return ok({"from_format": from_format, "to_format": to_format, "result": result})
        except Exception as exc:
            return err(f"data_convert failed: {exc}")

    @mcp.tool()
    def csv_convert(
        text: str,
        mode: Literal["csv_to_json", "json_to_csv"],
        delimiter: str = ",",
        has_header: bool = True,
        indent: int = 2,
        fieldnames: Optional[List[str]] = None,
    ) -> Dict[str, object]:
        """Convert between CSV text and JSON."""
        try:
            if len(delimiter) != 1:
                return err("delimiter must be a single character")

            if mode == "csv_to_json":
                if has_header:
                    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
                    rows = list(reader)
                else:
                    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
                    rows = list(reader)

                return ok({"mode": mode, "rows": len(rows), "result": json.dumps(rows, ensure_ascii=False, indent=indent)})

            data = json.loads(text)
            if not isinstance(data, list):
                return err("json_to_csv requires a JSON array")

            output = io.StringIO()
            if not data:
                return ok({"mode": mode, "rows": 0, "result": ""})

            if all(isinstance(item, dict) for item in data):
                resolved_fields = list(fieldnames or [])
                if not resolved_fields:
                    seen: Dict[str, None] = {}
                    for item in data:
                        for key in item.keys():
                            seen.setdefault(key, None)
                    resolved_fields = list(seen.keys())

                writer = csv.DictWriter(output, fieldnames=resolved_fields, delimiter=delimiter)
                if has_header:
                    writer.writeheader()
                writer.writerows(data)
            elif all(isinstance(item, list) for item in data):
                writer = csv.writer(output, delimiter=delimiter)
                if has_header and fieldnames:
                    writer.writerow(fieldnames)
                writer.writerows(data)
            else:
                return err("json_to_csv requires an array of objects or an array of arrays")

            return ok({"mode": mode, "rows": len(data), "result": output.getvalue()})
        except Exception as exc:
            return err(f"csv_convert failed: {exc}")

    @mcp.tool()
    def json_query(
        text: str,
        path: str,
        default_json: Optional[str] = None,
        pretty: bool = True,
    ) -> Dict[str, object]:
        """Read a nested value from JSON using dotted and indexed paths like a.b[0].c."""
        try:
            document = json.loads(text)
            try:
                result = _query_json_value(document, path)
                found = True
            except (KeyError, IndexError, ValueError) as exc:
                if default_json is None:
                    raise exc
                result = json.loads(default_json)
                found = False

            rendered = json.dumps(result, ensure_ascii=False, indent=2 if pretty else None)
            return ok({"path": path, "found": found, "result": result, "rendered": rendered})
        except Exception as exc:
            return err(f"json_query failed: {exc}")
