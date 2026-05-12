from __future__ import annotations

import datetime as dt
import os
import email
from email import policy
import importlib.util
import json
import marshal
import re
import struct
import ctypes
from ctypes import wintypes
import zlib
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok


ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+)? ?(?P<path>[^"]*?) ?HTTP/[^"]*" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)
FAILED_AUTH_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
ACCEPTED_AUTH_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
PDF_OBJECT_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj(.*?)endobj", re.DOTALL)
STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
STRING_RE = re.compile(rb"\((?:\\.|[^\\)])*\)\s*Tj")
ARRAY_STRING_RE = re.compile(rb"\[(.*?)\]\s*TJ", re.DOTALL)


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "pdf_extract_text": True,
        "pdf_extract_streams": True,
        "pyc_info": True,
        "timestamp_convert": True,
        "access_log_analyze": True,
        "auth_log_analyze": True,
        "linux_shadow_parse": True,
        "email_header_analyze": True,
        "ntfs_ads_list": True,
    }


def _pdf_stream_entries(data: bytes) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for match in PDF_OBJECT_RE.finditer(data):
        obj_num = int(match.group(1))
        generation = int(match.group(2))
        object_body = match.group(3)
        filters = re.findall(rb"/Filter\s*/([A-Za-z0-9]+)", object_body)
        filter_names = [item.decode("ascii", errors="replace") for item in filters]
        for stream_index, stream_match in enumerate(STREAM_RE.finditer(object_body)):
            raw_stream = stream_match.group(1)
            decoded_stream = raw_stream
            decoded = False
            if b"FlateDecode" in object_body:
                try:
                    decoded_stream = zlib.decompress(raw_stream)
                    decoded = True
                except Exception:
                    decoded_stream = raw_stream
            entries.append(
                {
                    "object_number": obj_num,
                    "generation": generation,
                    "stream_index": stream_index,
                    "filters": filter_names,
                    "decoded": decoded,
                    "raw": raw_stream,
                    "decoded_stream": decoded_stream,
                }
            )
    return entries


def _pdf_unescape(value: bytes) -> str:
    text = value.strip()
    if text.endswith(b"Tj"):
        text = text[:-2].rstrip()
    if text.startswith(b"(") and text.endswith(b")"):
        text = text[1:-1]
    text = text.replace(rb"\(", b"(").replace(rb"\)", b")").replace(rb"\\", b"\\")
    return text.decode("latin-1", errors="replace")


def _pdf_extract_text_blocks(data: bytes) -> list[str]:
    text_blocks: list[str] = []
    for entry in _pdf_stream_entries(data):
        payload = entry["decoded_stream"]
        for match in STRING_RE.finditer(payload):
            text_blocks.append(_pdf_unescape(match.group(0)))
        for array_match in ARRAY_STRING_RE.finditer(payload):
            strings = re.findall(rb"\((?:\\.|[^\\)])*\)", array_match.group(1))
            joined = "".join(_pdf_unescape(item + b"Tj") for item in strings)
            if joined:
                text_blocks.append(joined)
    return text_blocks


if hasattr(ctypes, "windll"):
    class WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [
            ("StreamSize", ctypes.c_longlong),
            ("cStreamName", wintypes.WCHAR * 296),
        ]


def _list_ntfs_streams(path: Path) -> list[dict[str, object]]:
    if os.name != "nt":
        raise RuntimeError("NTFS ADS listing is only available on Windows")
    if not hasattr(ctypes, "windll"):
        raise RuntimeError("Windows stream enumeration API is unavailable")

    FindFirstStreamW = ctypes.windll.kernel32.FindFirstStreamW
    FindFirstStreamW.argtypes = [wintypes.LPCWSTR, wintypes.INT, ctypes.POINTER(WIN32_FIND_STREAM_DATA), wintypes.DWORD]
    FindFirstStreamW.restype = wintypes.HANDLE
    FindNextStreamW = ctypes.windll.kernel32.FindNextStreamW
    FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.POINTER(WIN32_FIND_STREAM_DATA)]
    FindNextStreamW.restype = wintypes.BOOL
    FindClose = ctypes.windll.kernel32.FindClose
    FindClose.argtypes = [wintypes.HANDLE]

    data = WIN32_FIND_STREAM_DATA()
    handle = FindFirstStreamW(str(path), 0, ctypes.byref(data), 0)
    invalid_handle = wintypes.HANDLE(-1).value
    if handle == invalid_handle:
        return []
    streams: list[dict[str, object]] = []
    try:
        while True:
            name = str(data.cStreamName)
            streams.append({"name": name, "size": int(data.StreamSize)})
            if not FindNextStreamW(handle, ctypes.byref(data)):
                break
    finally:
        FindClose(handle)
    return streams


def register_analysis_extras_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def pdf_extract_text(file_path: str, max_blocks: int = 500) -> Dict[str, object]:
        """Extract text-like content from PDF streams, including FlateDecode streams."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            if not data.startswith(b"%PDF-"):
                return err("not a PDF file")
            blocks = _pdf_extract_text_blocks(data)
            return ok({"file_path": str(path), "block_count": len(blocks), "blocks": blocks[:max_blocks], "truncated": len(blocks) > max_blocks})
        except Exception as exc:
            return err(f"pdf_extract_text failed: {exc}")

    @mcp.tool()
    def pdf_extract_streams(file_path: str, output_dir: str = "") -> Dict[str, object]:
        """Extract raw and decoded PDF streams, optionally writing them to disk."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            if not data.startswith(b"%PDF-"):
                return err("not a PDF file")
            streams = _pdf_stream_entries(data)
            written: list[dict[str, Any]] = []
            target_dir = Path(output_dir).expanduser().resolve() if output_dir else None
            if target_dir:
                target_dir.mkdir(parents=True, exist_ok=True)
            for stream in streams:
                payload: dict[str, Any] = {
                    "object_number": stream["object_number"],
                    "generation": stream["generation"],
                    "stream_index": stream["stream_index"],
                    "filters": stream["filters"],
                    "decoded": stream["decoded"],
                    "raw_size": len(stream["raw"]),
                    "decoded_size": len(stream["decoded_stream"]),
                }
                if target_dir is not None:
                    raw_path = target_dir / f"obj_{stream['object_number']}_{stream['stream_index']}.raw.bin"
                    raw_path.write_bytes(stream["raw"])
                    payload["raw_path"] = str(raw_path)
                    if stream["decoded"]:
                        decoded_path = target_dir / f"obj_{stream['object_number']}_{stream['stream_index']}.decoded.bin"
                        decoded_path.write_bytes(stream["decoded_stream"])
                        payload["decoded_path"] = str(decoded_path)
                written.append(payload)
            return ok({"file_path": str(path), "stream_count": len(written), "streams": written})
        except Exception as exc:
            return err(f"pdf_extract_streams failed: {exc}")

    @mcp.tool()
    def pyc_info(file_path: str) -> Dict[str, object]:
        """Read Python .pyc header metadata such as magic bytes, timestamp, and invalidation mode."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            if len(data) < 16:
                return err("file is too small to be a valid pyc")
            magic = data[:4]
            bitfield = struct.unpack("<I", data[4:8])[0]
            payload: Dict[str, object] = {
                "file_path": str(path),
                "magic_hex": magic.hex(),
                "current_interpreter_magic_hex": importlib.util.MAGIC_NUMBER.hex(),
                "bitfield": bitfield,
                "hash_based": bool(bitfield & 0x01),
            }
            if bitfield & 0x01:
                payload["source_hash_hex"] = data[8:16].hex()
            else:
                timestamp = struct.unpack("<I", data[8:12])[0]
                source_size = struct.unpack("<I", data[12:16])[0]
                payload["timestamp"] = timestamp
                payload["timestamp_iso_utc"] = dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc).isoformat()
                payload["source_size"] = source_size
            try:
                marshal.loads(data[16:])
                payload["marshal_payload_valid"] = True
            except Exception as marshal_exc:
                payload["marshal_payload_valid"] = False
                payload["marshal_error"] = str(marshal_exc)
            return ok(payload)
        except Exception as exc:
            return err(f"pyc_info failed: {exc}")

    @mcp.tool()
    def timestamp_convert(
        value: str,
        from_kind: Literal["auto", "unix", "unix_ms", "filetime", "iso"] = "auto",
        to_kind: Literal["iso", "unix", "unix_ms", "filetime", "all"] = "all",
    ) -> Dict[str, object]:
        """Convert Unix, Unix-ms, FILETIME, and ISO timestamps."""
        try:
            raw = value.strip()
            if from_kind == "auto":
                if re.fullmatch(r"\d{17,20}", raw):
                    from_kind = "filetime"
                elif re.fullmatch(r"\d{13}", raw):
                    from_kind = "unix_ms"
                elif re.fullmatch(r"\d{10}(?:\.\d+)?", raw):
                    from_kind = "unix"
                else:
                    from_kind = "iso"

            if from_kind == "unix":
                dt_value = dt.datetime.fromtimestamp(float(raw), tz=dt.timezone.utc)
            elif from_kind == "unix_ms":
                dt_value = dt.datetime.fromtimestamp(float(raw) / 1000.0, tz=dt.timezone.utc)
            elif from_kind == "filetime":
                dt_value = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=int(raw) / 10)
            else:
                dt_value = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if dt_value.tzinfo is None:
                    dt_value = dt_value.replace(tzinfo=dt.timezone.utc)

            unix_seconds = dt_value.timestamp()
            filetime = int((dt_value - dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)).total_seconds() * 10_000_000)
            payload = {
                "iso": dt_value.astimezone(dt.timezone.utc).isoformat(),
                "unix": unix_seconds,
                "unix_ms": int(unix_seconds * 1000),
                "filetime": filetime,
            }
            if to_kind == "all":
                return ok(payload)
            return ok({to_kind: payload[to_kind]})
        except Exception as exc:
            return err(f"timestamp_convert failed: {exc}")

    @mcp.tool()
    def access_log_analyze(file_path: str, max_results: int = 20) -> Dict[str, object]:
        """Analyze Apache/Nginx access logs for top IPs, paths, status codes, and suspicious requests."""
        try:
            path = ensure_file(file_path)
            top_ips: dict[str, int] = {}
            top_paths: dict[str, int] = {}
            status_counts: dict[str, int] = {}
            user_agents: dict[str, int] = {}
            suspicious: list[dict[str, str]] = []
            patterns = [r"\.\./", r"union\s+select", r"/etc/passwd", r"cmd=", r"powershell", r"base64", r"wget ", r"curl "]
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_number, line in enumerate(handle, start=1):
                    match = ACCESS_LOG_RE.match(line.strip())
                    if not match:
                        continue
                    record = match.groupdict(default="")
                    ip = record["ip"]
                    req_path = record["path"]
                    status = record["status"]
                    ua = record.get("ua", "")
                    top_ips[ip] = top_ips.get(ip, 0) + 1
                    top_paths[req_path] = top_paths.get(req_path, 0) + 1
                    status_counts[status] = status_counts.get(status, 0) + 1
                    if ua:
                        user_agents[ua] = user_agents.get(ua, 0) + 1
                    lowered = req_path.lower()
                    if any(re.search(pattern, lowered) for pattern in patterns):
                        suspicious.append({"line": str(line_number), "ip": ip, "path": req_path, "status": status})
            rank = lambda mapping: sorted(mapping.items(), key=lambda item: item[1], reverse=True)[:max_results]
            return ok({"file_path": str(path), "top_ips": rank(top_ips), "top_paths": rank(top_paths), "status_counts": rank(status_counts), "top_user_agents": rank(user_agents), "suspicious": suspicious[:max_results]})
        except Exception as exc:
            return err(f"access_log_analyze failed: {exc}")

    @mcp.tool()
    def auth_log_analyze(file_path: str, max_results: int = 20) -> Dict[str, object]:
        """Analyze Linux auth.log for failed and successful login patterns."""
        try:
            path = ensure_file(file_path)
            failed_by_ip: dict[str, int] = {}
            failed_by_user: dict[str, int] = {}
            success_by_ip: dict[str, int] = {}
            success_by_user: dict[str, int] = {}
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    failed = FAILED_AUTH_RE.search(line)
                    if failed:
                        ip = failed.group("ip")
                        user = failed.group("user")
                        failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1
                        failed_by_user[user] = failed_by_user.get(user, 0) + 1
                    accepted = ACCEPTED_AUTH_RE.search(line)
                    if accepted:
                        ip = accepted.group("ip")
                        user = accepted.group("user")
                        success_by_ip[ip] = success_by_ip.get(ip, 0) + 1
                        success_by_user[user] = success_by_user.get(user, 0) + 1
            rank = lambda mapping: sorted(mapping.items(), key=lambda item: item[1], reverse=True)[:max_results]
            return ok({"file_path": str(path), "failed_by_ip": rank(failed_by_ip), "failed_by_user": rank(failed_by_user), "success_by_ip": rank(success_by_ip), "success_by_user": rank(success_by_user)})
        except Exception as exc:
            return err(f"auth_log_analyze failed: {exc}")

    @mcp.tool()
    def linux_shadow_parse(text: str) -> Dict[str, object]:
        """Parse Linux /etc/shadow lines and extract hash algorithm, salt, rounds, and status clues."""
        try:
            entries: list[dict[str, object]] = []
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(":")
                if len(parts) < 2:
                    continue
                username, password_field = parts[0], parts[1]
                entry: dict[str, object] = {"username": username, "password_field": password_field}
                if password_field in {"!", "*", "!!"} or password_field.startswith("!"):
                    entry["locked"] = True
                if password_field.startswith("$"):
                    tokens = password_field.split("$")
                    algorithm_id = tokens[1] if len(tokens) > 1 else ""
                    algorithm_map = {"1": "md5crypt", "2a": "bcrypt", "2y": "bcrypt", "5": "sha256crypt", "6": "sha512crypt", "y": "yescrypt", "gy": "gost-yescrypt"}
                    entry["algorithm_id"] = algorithm_id
                    entry["algorithm"] = algorithm_map.get(algorithm_id, "unknown")
                    if "rounds=" in password_field:
                        rounds_match = re.search(r"rounds=(\d+)", password_field)
                        if rounds_match:
                            entry["rounds"] = int(rounds_match.group(1))
                    meaningful = [token for token in tokens[2:] if token]
                    if meaningful:
                        if meaningful[0].startswith("rounds=") and len(meaningful) >= 2:
                            entry["salt"] = meaningful[1]
                            if len(meaningful) >= 3:
                                entry["hash"] = meaningful[2]
                        else:
                            entry["salt"] = meaningful[0]
                            if len(meaningful) >= 2:
                                entry["hash"] = meaningful[1]
                entries.append(entry)
            return ok({"entry_count": len(entries), "entries": entries})
        except Exception as exc:
            return err(f"linux_shadow_parse failed: {exc}")

    @mcp.tool()
    def email_header_analyze(text: str) -> Dict[str, object]:
        """Analyze email headers for route chain, source IPs, SPF/DKIM/DMARC hints, and suspicious markers."""
        try:
            message = email.message_from_string(text, policy=policy.default)
            received = message.get_all("Received", [])
            ip_matches = []
            for header in received:
                ip_matches.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", str(header)))
            auth_results = message.get("Authentication-Results", "")
            payload = {
                "subject": message.get("Subject"),
                "from": message.get("From"),
                "to": message.get("To"),
                "date": message.get("Date"),
                "message_id": message.get("Message-ID"),
                "return_path": message.get("Return-Path"),
                "reply_to": message.get("Reply-To"),
                "received_count": len(received),
                "received_chain": [str(item) for item in received],
                "source_ips": ip_matches,
                "spf": {
                    "received_spf": message.get("Received-SPF"),
                    "auth_results_fragment": auth_results,
                    "pass": "spf=pass" in auth_results.lower() or "pass" in str(message.get("Received-SPF", "")).lower(),
                },
                "dkim": {
                    "signature_present": bool(message.get("DKIM-Signature")),
                    "pass": "dkim=pass" in auth_results.lower(),
                },
                "dmarc": {
                    "pass": "dmarc=pass" in auth_results.lower(),
                },
            }
            suspicious = []
            from_value = str(message.get("From", ""))
            return_path = str(message.get("Return-Path", ""))
            if return_path and from_value and return_path not in from_value:
                suspicious.append("Return-Path and From do not match")
            if payload["received_count"] == 0:
                suspicious.append("No Received headers found")
            if payload["spf"]["pass"] is False and payload["dkim"]["pass"] is False:
                suspicious.append("Neither SPF nor DKIM passed")
            payload["suspicious"] = suspicious
            return ok(payload)
        except Exception as exc:
            return err(f"email_header_analyze failed: {exc}")

    @mcp.tool()
    def ntfs_ads_list(file_path: str) -> Dict[str, object]:
        """List NTFS alternate data streams for a file or directory on Windows."""
        try:
            path = Path(file_path).expanduser().resolve()
            if not path.exists():
                return err(f"path not found: {path}")
            streams = _list_ntfs_streams(path)
            return ok({"path": str(path), "stream_count": len(streams), "streams": streams})
        except Exception as exc:
            return err(f"ntfs_ads_list failed: {exc}")
