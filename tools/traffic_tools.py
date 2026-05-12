from __future__ import annotations

import base64
import csv
import io
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count


def _discover_existing_path(candidates: List[str]) -> Optional[Path]:
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.exists():
            return path.resolve()
    return None


TSHARK_EXE = _discover_existing_path(
    [
        os.getenv("MISC_MCP_TSHARK_EXE", ""),
        r"E:\ctf tool\wireshark\tshark.exe",
        r"E:\ctftool\wireshark\tshark.exe",
        shutil.which("tshark") or "",
    ]
)
CAPINFOS_EXE = _discover_existing_path(
    [
        os.getenv("MISC_MCP_CAPINFOS_EXE", ""),
        r"E:\ctf tool\wireshark\capinfos.exe",
        r"E:\ctftool\wireshark\capinfos.exe",
        shutil.which("capinfos") or "",
    ]
)


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "tshark_exe": TSHARK_EXE is not None,
        "capinfos_exe": CAPINFOS_EXE is not None,
    }


def get_feature_flags() -> Dict[str, bool]:
    enabled = TSHARK_EXE is not None
    return {
        "pcap_overview": CAPINFOS_EXE is not None,
        "pcap_protocol_hierarchy": enabled,
        "pcap_conversations": enabled,
        "pcap_packet_summary": enabled,
        "pcap_follow_stream": enabled,
        "pcap_dns_summary": enabled,
        "pcap_http_summary": enabled,
        "pcap_extract_credentials": enabled,
        "pcap_export_objects": enabled,
    }


def _startupinfo() -> Optional[subprocess.STARTUPINFO]:
    if os.name != "nt":
        return None
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return startupinfo


def _run_command(command: List[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        startupinfo=_startupinfo(),
        check=False,
    )


def _tool_failure(message: str, payload: Dict[str, object]) -> Dict[str, object]:
    return {
        "ok": False,
        "error": message,
        "data": payload,
    }


def _trim_text(value: str, max_output_chars: int) -> tuple[str, bool]:
    if len(value) <= max_output_chars:
        return value, False
    return value[:max_output_chars], True


def _parse_tsv(output: str) -> List[Dict[str, str]]:
    rows = list(csv.reader(io.StringIO(output), delimiter="\t"))
    if not rows:
        return []
    header = rows[0]
    parsed: List[Dict[str, str]] = []
    for row in rows[1:]:
        record = {header[index]: (row[index] if index < len(row) else "") for index in range(len(header))}
        parsed.append(record)
    return parsed


def _run_tshark(file_path: str, extra_args: List[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    if TSHARK_EXE is None:
        raise FileNotFoundError("tshark is unavailable")
    ensure_file(file_path)
    command = [str(TSHARK_EXE), "-r", str(Path(file_path).expanduser().resolve())] + extra_args
    return _run_command(command, timeout_seconds)


def register_traffic_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def pcap_overview(
        file_path: str,
        timeout_seconds: int = 120,
    ) -> Dict[str, object]:
        """Read basic capture metadata using capinfos."""
        try:
            if CAPINFOS_EXE is None:
                return err("pcap_overview requires capinfos.exe")
            ensure_file(file_path)
            validate_count(timeout_seconds, 1, 3600)

            command = [str(CAPINFOS_EXE), str(Path(file_path).expanduser().resolve())]
            completed = _run_command(command, timeout_seconds)
            payload = {"command": command, "stdout": completed.stdout, "stderr": completed.stderr}
            if completed.returncode != 0:
                return _tool_failure("capinfos failed", payload)

            info: Dict[str, object] = {}
            interfaces: List[Dict[str, str]] = []
            current_interface: Optional[Dict[str, str]] = None

            for line in completed.stdout.splitlines():
                if line.startswith("Interface #"):
                    if current_interface is not None:
                        interfaces.append(current_interface)
                    current_interface = {"header": line.strip()}
                    continue
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                normalized_key = key.strip().lower().replace(" ", "_")
                if current_interface is not None and key.startswith(" "):
                    current_interface[normalized_key] = value.strip()
                else:
                    info[normalized_key] = value.strip()

            if current_interface is not None:
                interfaces.append(current_interface)
            info["interfaces"] = interfaces
            return ok(info)
        except Exception as exc:
            return err(f"pcap_overview failed: {exc}")

    @mcp.tool()
    def pcap_protocol_hierarchy(
        file_path: str,
        display_filter: str = "",
        timeout_seconds: int = 120,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Show Wireshark protocol hierarchy statistics for a capture."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_protocol_hierarchy requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_output_chars, 100, 2_000_000)

            args: List[str] = []
            if display_filter:
                args.extend(["-Y", display_filter])
            args.extend(["-q", "-z", "io,phs"])
            completed = _run_tshark(file_path, args, timeout_seconds)
            stdout, truncated = _trim_text(completed.stdout, max_output_chars)
            payload = {"stdout": stdout, "stderr": completed.stderr, "truncated": truncated}
            if completed.returncode != 0:
                return _tool_failure("tshark protocol hierarchy failed", payload)
            return ok(payload)
        except Exception as exc:
            return err(f"pcap_protocol_hierarchy failed: {exc}")

    @mcp.tool()
    def pcap_conversations(
        file_path: str,
        conversation_type: Literal["tcp", "udp", "ip", "eth"] = "tcp",
        timeout_seconds: int = 120,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Show conversation statistics for TCP, UDP, IP, or Ethernet traffic."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_conversations requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_output_chars, 100, 2_000_000)

            completed = _run_tshark(file_path, ["-q", "-z", f"conv,{conversation_type}"], timeout_seconds)
            stdout, truncated = _trim_text(completed.stdout, max_output_chars)
            payload = {"conversation_type": conversation_type, "stdout": stdout, "stderr": completed.stderr, "truncated": truncated}
            if completed.returncode != 0:
                return _tool_failure("tshark conversations failed", payload)
            return ok(payload)
        except Exception as exc:
            return err(f"pcap_conversations failed: {exc}")

    @mcp.tool()
    def pcap_packet_summary(
        file_path: str,
        display_filter: str = "",
        max_packets: int = 200,
        timeout_seconds: int = 120,
    ) -> Dict[str, object]:
        """Return a structured packet summary suitable for agents."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_packet_summary requires tshark.exe")
            validate_count(max_packets, 1, 5000)
            validate_count(timeout_seconds, 1, 3600)

            args: List[str] = []
            if display_filter:
                args.extend(["-Y", display_filter])
            args.extend(
                [
                    "-c",
                    str(max_packets),
                    "-T",
                    "fields",
                    "-E",
                    "header=y",
                    "-E",
                    "separator=\t",
                    "-e",
                    "frame.number",
                    "-e",
                    "frame.time_epoch",
                    "-e",
                    "ip.src",
                    "-e",
                    "ip.dst",
                    "-e",
                    "tcp.srcport",
                    "-e",
                    "tcp.dstport",
                    "-e",
                    "udp.srcport",
                    "-e",
                    "udp.dstport",
                    "-e",
                    "_ws.col.Protocol",
                    "-e",
                    "_ws.col.Info",
                ]
            )
            completed = _run_tshark(file_path, args, timeout_seconds)
            if completed.returncode != 0:
                return _tool_failure("tshark packet summary failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            return ok({"count": len(rows), "packets": rows})
        except Exception as exc:
            return err(f"pcap_packet_summary failed: {exc}")

    @mcp.tool()
    def pcap_follow_stream(
        file_path: str,
        protocol: Literal["tcp", "udp"] = "tcp",
        stream_index: int = 0,
        output_format: Literal["ascii", "hex", "raw"] = "ascii",
        timeout_seconds: int = 120,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Follow a TCP or UDP stream using tshark."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_follow_stream requires tshark.exe")
            if stream_index < 0:
                return err("stream_index must be >= 0")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_output_chars, 100, 2_000_000)

            completed = _run_tshark(
                file_path,
                ["-q", "-z", f"follow,{protocol},{output_format},{stream_index}"],
                timeout_seconds,
            )
            stdout, truncated = _trim_text(completed.stdout, max_output_chars)
            payload = {
                "protocol": protocol,
                "stream_index": stream_index,
                "output_format": output_format,
                "stream_data": stdout,
                "stderr": completed.stderr,
                "truncated": truncated,
            }
            if completed.returncode != 0:
                return _tool_failure("tshark follow stream failed", payload)
            return ok(payload)
        except Exception as exc:
            return err(f"pcap_follow_stream failed: {exc}")

    @mcp.tool()
    def pcap_dns_summary(
        file_path: str,
        max_results: int = 200,
        timeout_seconds: int = 120,
    ) -> Dict[str, object]:
        """Extract DNS query and response information from a capture."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_dns_summary requires tshark.exe")
            validate_count(max_results, 1, 5000)
            validate_count(timeout_seconds, 1, 3600)

            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "dns",
                    "-c",
                    str(max_results),
                    "-T",
                    "fields",
                    "-E",
                    "header=y",
                    "-E",
                    "separator=\t",
                    "-e",
                    "frame.number",
                    "-e",
                    "ip.src",
                    "-e",
                    "ip.dst",
                    "-e",
                    "dns.qry.name",
                    "-e",
                    "dns.qry.type",
                    "-e",
                    "dns.a",
                    "-e",
                    "dns.aaaa",
                    "-e",
                    "dns.cname",
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark dns summary failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            unique_queries = sorted({row.get("dns.qry.name", "") for row in rows if row.get("dns.qry.name", "")})
            return ok({"count": len(rows), "unique_queries": unique_queries, "records": rows})
        except Exception as exc:
            return err(f"pcap_dns_summary failed: {exc}")

    @mcp.tool()
    def pcap_http_summary(
        file_path: str,
        max_results: int = 200,
        timeout_seconds: int = 120,
    ) -> Dict[str, object]:
        """Extract HTTP requests and responses from a capture."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_http_summary requires tshark.exe")
            validate_count(max_results, 1, 5000)
            validate_count(timeout_seconds, 1, 3600)

            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "http.request or http.response",
                    "-c",
                    str(max_results),
                    "-T",
                    "fields",
                    "-E",
                    "header=y",
                    "-E",
                    "separator=\t",
                    "-e",
                    "frame.number",
                    "-e",
                    "ip.src",
                    "-e",
                    "ip.dst",
                    "-e",
                    "http.host",
                    "-e",
                    "http.request.method",
                    "-e",
                    "http.request.uri",
                    "-e",
                    "http.response.code",
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark http summary failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            return ok({"count": len(rows), "records": rows})
        except Exception as exc:
            return err(f"pcap_http_summary failed: {exc}")

    @mcp.tool()
    def pcap_extract_credentials(
        file_path: str,
        timeout_seconds: int = 180,
        max_matches: int = 100,
    ) -> Dict[str, object]:
        """Extract potential plaintext credentials from HTTP Basic Auth, FTP, and Telnet traffic."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_extract_credentials requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_matches, 1, 5000)

            credentials: List[Dict[str, object]] = []

            http_completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "http.authbasic",
                    "-T",
                    "fields",
                    "-E",
                    "header=y",
                    "-E",
                    "separator=\t",
                    "-e",
                    "frame.number",
                    "-e",
                    "ip.src",
                    "-e",
                    "ip.dst",
                    "-e",
                    "http.authbasic",
                ],
                timeout_seconds,
            )
            if http_completed.returncode == 0:
                for row in _parse_tsv(http_completed.stdout):
                    token = row.get("http.authbasic", "")
                    if not token:
                        continue
                    try:
                        decoded = base64.b64decode(token).decode("utf-8", errors="replace")
                    except Exception:
                        decoded = token
                    username, _, password = decoded.partition(":")
                    credentials.append(
                        {
                            "type": "http_basic",
                            "frame_number": row.get("frame.number", ""),
                            "src": row.get("ip.src", ""),
                            "dst": row.get("ip.dst", ""),
                            "username": username,
                            "password": password,
                            "raw": decoded,
                        }
                    )

            ftp_completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "ftp.request.command == USER or ftp.request.command == PASS",
                    "-T",
                    "fields",
                    "-E",
                    "header=y",
                    "-E",
                    "separator=\t",
                    "-e",
                    "frame.number",
                    "-e",
                    "tcp.stream",
                    "-e",
                    "ftp.request.command",
                    "-e",
                    "ftp.request.arg",
                ],
                timeout_seconds,
            )
            if ftp_completed.returncode == 0:
                ftp_streams: Dict[str, Dict[str, str]] = {}
                for row in _parse_tsv(ftp_completed.stdout):
                    stream = row.get("tcp.stream", "")
                    command = row.get("ftp.request.command", "").upper()
                    argument = row.get("ftp.request.arg", "")
                    if not stream:
                        continue
                    ftp_streams.setdefault(stream, {})
                    if command == "USER":
                        ftp_streams[stream]["username"] = argument
                        ftp_streams[stream]["user_frame"] = row.get("frame.number", "")
                    elif command == "PASS":
                        ftp_streams[stream]["password"] = argument
                        ftp_streams[stream]["pass_frame"] = row.get("frame.number", "")

                for stream, info in ftp_streams.items():
                    if "username" in info or "password" in info:
                        credentials.append(
                            {
                                "type": "ftp",
                                "tcp_stream": stream,
                                "username": info.get("username", ""),
                                "password": info.get("password", ""),
                                "frame_numbers": [info.get("user_frame", ""), info.get("pass_frame", "")],
                            }
                        )

            telnet_completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "telnet.data",
                    "-T",
                    "fields",
                    "-E",
                    "header=y",
                    "-E",
                    "separator=\t",
                    "-e",
                    "frame.number",
                    "-e",
                    "tcp.stream",
                    "-e",
                    "telnet.data",
                ],
                timeout_seconds,
            )
            if telnet_completed.returncode == 0:
                for row in _parse_tsv(telnet_completed.stdout):
                    data_hex = row.get("telnet.data", "").replace(":", "").strip()
                    if not data_hex:
                        continue
                    try:
                        decoded = bytes.fromhex(data_hex).decode("utf-8", errors="replace")
                    except Exception:
                        decoded = data_hex
                    lowered = decoded.lower()
                    if "login" in lowered or "password" in lowered or "user" in lowered:
                        credentials.append(
                            {
                                "type": "telnet_hint",
                                "tcp_stream": row.get("tcp.stream", ""),
                                "frame_number": row.get("frame.number", ""),
                                "data": decoded,
                            }
                        )

            if len(credentials) > max_matches:
                credentials = credentials[:max_matches]

            return ok({"count": len(credentials), "credentials": credentials})
        except Exception as exc:
            return err(f"pcap_extract_credentials failed: {exc}")

    @mcp.tool()
    def pcap_export_objects(
        file_path: str,
        protocol: Literal["http", "smb", "tftp", "ftp-data", "dicom", "imf"] = "http",
        output_dir: str = "exported_objects",
        timeout_seconds: int = 180,
    ) -> Dict[str, object]:
        """Export protocol objects from a capture using tshark."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_export_objects requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            ensure_file(file_path)

            destination = Path(output_dir).expanduser().resolve()
            destination.mkdir(parents=True, exist_ok=True)
            completed = _run_tshark(
                file_path,
                ["--export-objects", f"{protocol},{destination}"],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark export objects failed", {"stdout": completed.stdout, "stderr": completed.stderr})

            exported_files = [str(path) for path in destination.rglob("*") if path.is_file()]
            return ok(
                {
                    "protocol": protocol,
                    "output_dir": str(destination),
                    "exported_count": len(exported_files),
                    "files": exported_files,
                }
            )
        except Exception as exc:
            return err(f"pcap_export_objects failed: {exc}")
