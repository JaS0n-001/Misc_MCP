from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import textwrap
import time
import unicodedata
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, normalize_base64_padding, ok, validate_count


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "core_tools": True,
        "dependency_status": True,
        "hash_text": True,
        "base64_codec": True,
        "url_codec": True,
        "json_format": True,
        "regex_match": True,
        "text_stats": True,
        "generate_uuid": True,
        "text_transform": True,
        "text_replace": True,
        "text_extract": True,
    }


def _slugify(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value)
    ascii_text = normalized.encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^A-Za-z0-9]+", "-", ascii_text).strip("-").lower()
    return slug


def register_basic_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    @mcp.tool()
    def dependency_status() -> Dict[str, Any]:
        """Show runtime information and optional dependency availability."""
        return ok(context.runtime_snapshot())

    @mcp.tool()
    def now(
        timezone_mode: Literal["utc", "local"] = "utc",
        include_timestamp: bool = True,
    ) -> Dict[str, Any]:
        """Get the current time in UTC or the local timezone."""
        try:
            dt = datetime.now(timezone.utc) if timezone_mode == "utc" else datetime.now().astimezone()
            payload: Dict[str, Any] = {"iso": dt.isoformat(), "timezone": str(dt.tzinfo)}
            if include_timestamp:
                payload["timestamp"] = time.time()
            return ok(payload)
        except Exception as exc:
            return err(f"now failed: {exc}")

    @mcp.tool()
    def generate_uuid(
        version: Literal["uuid1", "uuid4"] = "uuid4",
        count: int = 1,
    ) -> Dict[str, Any]:
        """Generate one or more UUID values."""
        try:
            validate_count(count, 1, 100)
            values = [str(uuid.uuid1() if version == "uuid1" else uuid.uuid4()) for _ in range(count)]
            return ok({"version": version, "count": count, "uuids": values})
        except Exception as exc:
            return err(f"generate_uuid failed: {exc}")

    @mcp.tool()
    def hash_text(
        text: str,
        algorithm: Literal["md5", "sha1", "sha256", "sha512"] = "sha256",
        encoding: Literal["utf-8", "ascii"] = "utf-8",
    ) -> Dict[str, Any]:
        """Hash a text string with a selected digest algorithm."""
        try:
            raw = text.encode(encoding)
            digest = getattr(hashlib, algorithm)()
            digest.update(raw)
            return ok({"algorithm": algorithm, "encoding": encoding, "digest": digest.hexdigest(), "length": len(text)})
        except Exception as exc:
            return err(f"hash_text failed: {exc}")

    @mcp.tool()
    def base64_codec(
        mode: Literal["encode", "decode"],
        text: str,
        encoding: Literal["utf-8", "ascii"] = "utf-8",
        urlsafe: bool = False,
    ) -> Dict[str, Any]:
        """Encode or decode Base64 text."""
        try:
            if mode == "encode":
                raw = text.encode(encoding)
                encoded = (
                    base64.urlsafe_b64encode(raw).decode("ascii")
                    if urlsafe
                    else base64.b64encode(raw).decode("ascii")
                )
                return ok({"mode": mode, "urlsafe": urlsafe, "result": encoded})

            normalized = normalize_base64_padding(text).encode("ascii")
            decoded = base64.urlsafe_b64decode(normalized) if urlsafe else base64.b64decode(normalized)
            return ok({"mode": mode, "urlsafe": urlsafe, "result": decoded.decode(encoding)})
        except Exception as exc:
            return err(f"base64_codec failed: {exc}")

    @mcp.tool()
    def url_codec(
        mode: Literal["encode", "decode"],
        text: str,
        plus_for_space: bool = False,
    ) -> Dict[str, Any]:
        """Encode or decode URL text."""
        try:
            if mode == "encode":
                result = urllib.parse.quote_plus(text) if plus_for_space else urllib.parse.quote(text, safe="")
            else:
                result = urllib.parse.unquote_plus(text) if plus_for_space else urllib.parse.unquote(text)
            return ok({"mode": mode, "result": result})
        except Exception as exc:
            return err(f"url_codec failed: {exc}")

    @mcp.tool()
    def json_format(
        text: str,
        mode: Literal["pretty", "compact", "validate"] = "pretty",
        sort_keys: bool = False,
        ensure_ascii: bool = False,
        indent: int = 2,
    ) -> Dict[str, Any]:
        """Validate, pretty-print, or compact JSON text."""
        try:
            obj = json.loads(text)
            if mode == "validate":
                return ok({"valid": True, "type": type(obj).__name__})

            if mode == "compact":
                result = json.dumps(obj, ensure_ascii=ensure_ascii, sort_keys=sort_keys, separators=(",", ":"))
            else:
                result = json.dumps(obj, ensure_ascii=ensure_ascii, sort_keys=sort_keys, indent=indent)

            return ok({"mode": mode, "result": result})
        except json.JSONDecodeError as exc:
            return err(f"invalid json: line {exc.lineno}, column {exc.colno}, msg={exc.msg}")
        except Exception as exc:
            return err(f"json_format failed: {exc}")

    @mcp.tool()
    def regex_match(
        pattern: str,
        text: str,
        flags: Optional[List[Literal["IGNORECASE", "MULTILINE", "DOTALL"]]] = None,
        find_all: bool = True,
    ) -> Dict[str, Any]:
        """Run a regular expression search against text."""
        try:
            re_flags = 0
            flag_map = {"IGNORECASE": re.IGNORECASE, "MULTILINE": re.MULTILINE, "DOTALL": re.DOTALL}
            for item in flags or []:
                re_flags |= flag_map[item]

            compiled = re.compile(pattern, re_flags)
            if find_all:
                matches = [
                    {
                        "match": match.group(0),
                        "groups": list(match.groups()),
                        "start": match.start(),
                        "end": match.end(),
                    }
                    for match in compiled.finditer(text)
                ]
                return ok({"count": len(matches), "matches": matches})

            match = compiled.search(text)
            if not match:
                return ok({"count": 0, "matches": []})

            return ok(
                {
                    "count": 1,
                    "matches": [
                        {
                            "match": match.group(0),
                            "groups": list(match.groups()),
                            "start": match.start(),
                            "end": match.end(),
                        }
                    ],
                }
            )
        except Exception as exc:
            return err(f"regex_match failed: {exc}")

    @mcp.tool()
    def text_stats(text: str) -> Dict[str, Any]:
        """Count lines, words, and characters in text."""
        try:
            return ok(
                {
                    "lines": len(text.splitlines()),
                    "words": len(text.split()),
                    "chars": len(text),
                    "chars_no_spaces": len(re.sub(r"\s+", "", text)),
                }
            )
        except Exception as exc:
            return err(f"text_stats failed: {exc}")

    @mcp.tool()
    def text_transform(
        text: str,
        operation: Literal[
            "upper",
            "lower",
            "title",
            "capitalize",
            "swapcase",
            "strip",
            "dedent",
            "collapse_whitespace",
            "reverse",
            "slugify",
        ],
    ) -> Dict[str, Any]:
        """Transform text into a different normalized representation."""
        try:
            handlers = {
                "upper": str.upper,
                "lower": str.lower,
                "title": str.title,
                "capitalize": str.capitalize,
                "swapcase": str.swapcase,
                "strip": str.strip,
                "dedent": textwrap.dedent,
                "collapse_whitespace": lambda value: re.sub(r"\s+", " ", value).strip(),
                "reverse": lambda value: value[::-1],
                "slugify": _slugify,
            }
            result = handlers[operation](text)
            return ok({"operation": operation, "result": result})
        except Exception as exc:
            return err(f"text_transform failed: {exc}")

    @mcp.tool()
    def text_replace(
        text: str,
        old: str,
        new: str,
        count: int = -1,
        regex: bool = False,
        ignore_case: bool = False,
    ) -> Dict[str, Any]:
        """Replace text using literal or regex matching."""
        try:
            replacement_count = 0 if count < 0 else count
            if regex:
                flags = re.IGNORECASE if ignore_case else 0
                result, replacements = re.subn(old, new, text, count=replacement_count, flags=flags)
            elif ignore_case:
                result, replacements = re.subn(
                    re.escape(old),
                    new,
                    text,
                    count=replacement_count,
                    flags=re.IGNORECASE,
                )
            else:
                if count < 0:
                    result = text.replace(old, new)
                    replacements = text.count(old)
                else:
                    result = text.replace(old, new, count)
                    replacements = min(text.count(old), count)

            return ok({"result": result, "replacements": replacements})
        except Exception as exc:
            return err(f"text_replace failed: {exc}")

    @mcp.tool()
    def text_extract(
        text: str,
        kind: Literal["emails", "urls", "ipv4", "uuids"],
        unique: bool = True,
    ) -> Dict[str, Any]:
        """Extract common structured tokens from text."""
        try:
            if kind == "emails":
                items = re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)
            elif kind == "urls":
                items = re.findall(r"https?://[^\s<>'\"`]+", text)
            elif kind == "uuids":
                items = re.findall(
                    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b",
                    text,
                )
            else:
                candidates = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
                items = []
                for candidate in candidates:
                    try:
                        ipaddress.IPv4Address(candidate)
                    except ValueError:
                        continue
                    items.append(candidate)

            if unique:
                deduped = list(dict.fromkeys(items))
                items = deduped

            return ok({"kind": kind, "count": len(items), "items": items})
        except Exception as exc:
            return err(f"text_extract failed: {exc}")
