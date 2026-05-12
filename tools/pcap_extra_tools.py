from __future__ import annotations

import base64
import math
import re
from collections import Counter
from typing import Dict

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, ok, validate_count
from tools.traffic_tools import TSHARK_EXE, _parse_tsv, _run_tshark, _tool_failure


def get_dependency_flags() -> Dict[str, bool]:
    return {"tshark_exe": TSHARK_EXE is not None}


def get_feature_flags() -> Dict[str, bool]:
    enabled = TSHARK_EXE is not None
    return {
        "pcap_ftp_summary": enabled,
        "pcap_smtp_summary": enabled,
        "pcap_icmp_extract": enabled,
        "pcap_dns_tunnel_summary": enabled,
        "webshell_traffic_detect": enabled,
        "bluetooth_obex_extract": enabled,
    }


def _hex_to_preview(value: str) -> Dict[str, str]:
    cleaned = value.replace(":", "").strip()
    try:
        data = bytes.fromhex(cleaned)
    except Exception:
        return {"hex": cleaned, "ascii": ""}
    return {
        "hex": cleaned,
        "ascii": data.decode("utf-8", errors="replace"),
        "base64": base64.b64encode(data).decode("ascii"),
    }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def register_pcap_extra_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def pcap_ftp_summary(file_path: str, timeout_seconds: int = 120, max_results: int = 200) -> Dict[str, object]:
        """Extract FTP commands and responses from a capture."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_ftp_summary requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_results, 1, 5000)
            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "ftp || ftp-data",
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
                    "ftp.request.command",
                    "-e",
                    "ftp.request.arg",
                    "-e",
                    "ftp.response.code",
                    "-e",
                    "ftp.response.arg",
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark ftp summary failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            return ok({"count": len(rows), "rows": rows[:max_results], "truncated": len(rows) > max_results})
        except Exception as exc:
            return err(f"pcap_ftp_summary failed: {exc}")

    @mcp.tool()
    def pcap_smtp_summary(file_path: str, timeout_seconds: int = 120, max_results: int = 200) -> Dict[str, object]:
        """Extract SMTP command and mail-content metadata from a capture."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_smtp_summary requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_results, 1, 5000)
            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "smtp || imf",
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
                    "smtp.req.command",
                    "-e",
                    "smtp.req.parameter",
                    "-e",
                    "smtp.response.code",
                    "-e",
                    "imf.subject",
                    "-e",
                    "imf.from",
                    "-e",
                    "imf.to",
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark smtp summary failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            return ok({"count": len(rows), "rows": rows[:max_results], "truncated": len(rows) > max_results})
        except Exception as exc:
            return err(f"pcap_smtp_summary failed: {exc}")

    @mcp.tool()
    def pcap_icmp_extract(file_path: str, timeout_seconds: int = 120, max_results: int = 200) -> Dict[str, object]:
        """Extract ICMP payload bytes to support simple tunnel or covert-channel challenges."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_icmp_extract requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_results, 1, 5000)
            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "icmp",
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
                    "icmp.type",
                    "-e",
                    "icmp.code",
                    "-e",
                    "data.data",
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark icmp extract failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            for row in rows:
                row["payload_preview"] = _hex_to_preview(row.get("data.data", ""))
            return ok({"count": len(rows), "rows": rows[:max_results], "truncated": len(rows) > max_results})
        except Exception as exc:
            return err(f"pcap_icmp_extract failed: {exc}")

    @mcp.tool()
    def pcap_dns_tunnel_summary(file_path: str, timeout_seconds: int = 120, max_results: int = 100) -> Dict[str, object]:
        """Summarize DNS queries and flag suspicious long or high-entropy subdomains."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_dns_tunnel_summary requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_results, 1, 5000)
            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "dns.qry.name",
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
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark dns tunnel summary failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            suspicious: list[dict[str, object]] = []
            roots = Counter()
            for row in rows:
                query = row.get("dns.qry.name", "")
                parts = [part for part in query.split(".") if part]
                if len(parts) >= 2:
                    roots[".".join(parts[-2:])] += 1
                label = parts[0] if parts else ""
                entropy = _shannon_entropy(label)
                looks_encoded = bool(re.fullmatch(r"[A-Za-z0-9+/=_-]{12,}", label))
                if len(label) >= 24 or entropy >= 3.5 or looks_encoded:
                    suspicious.append(
                        {
                            "frame.number": row.get("frame.number"),
                            "ip.src": row.get("ip.src"),
                            "ip.dst": row.get("ip.dst"),
                            "dns.qry.name": query,
                            "label_length": len(label),
                            "label_entropy": round(entropy, 4),
                            "looks_encoded": looks_encoded,
                        }
                    )
            return ok({"query_count": len(rows), "top_root_domains": roots.most_common(max_results), "suspicious_queries": suspicious[:max_results]})
        except Exception as exc:
            return err(f"pcap_dns_tunnel_summary failed: {exc}")

    @mcp.tool()
    def webshell_traffic_detect(file_path: str, timeout_seconds: int = 120, max_results: int = 100) -> Dict[str, object]:
        """Heuristically flag suspicious HTTP traffic that resembles common webshell communication patterns."""
        try:
            if TSHARK_EXE is None:
                return err("webshell_traffic_detect requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_results, 1, 5000)
            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "http.request",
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
                    "http.request.method",
                    "-e",
                    "http.request.uri",
                    "-e",
                    "http.user_agent",
                    "-e",
                    "http.content_length",
                    "-e",
                    "http.file_data",
                    "-e",
                    "tcp.stream",
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark webshell detection failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            suspicious: list[dict[str, object]] = []
            path_patterns = [r"\.php", r"\.jsp", r"\.aspx", r"/shell", r"/cmd", r"/upload", r"/login"]
            ua_patterns = [r"okhttp", r"python-requests", r"curl", r"mozilla/4\.0"]
            for row in rows:
                uri = row.get("http.request.uri", "") or ""
                ua = row.get("http.user_agent", "") or ""
                body_hex = row.get("http.file_data", "") or ""
                body_preview = _hex_to_preview(body_hex)
                body_ascii = body_preview.get("ascii", "")
                score = 0
                reasons: list[str] = []
                if row.get("http.request.method", "").upper() == "POST":
                    score += 1
                    reasons.append("POST request")
                if any(re.search(pattern, uri, re.IGNORECASE) for pattern in path_patterns):
                    score += 2
                    reasons.append("suspicious script-like URI")
                if any(re.search(pattern, ua, re.IGNORECASE) for pattern in ua_patterns):
                    score += 1
                    reasons.append("unusual user-agent")
                if len(body_ascii) >= 32 and _shannon_entropy(body_ascii) >= 4.3:
                    score += 2
                    reasons.append("high-entropy body")
                if re.search(r"(eval|assert|base64_decode|system|cmd=|pass=|shell|behinder|godzilla|antsword)", body_ascii, re.IGNORECASE):
                    score += 3
                    reasons.append("body contains webshell-like keywords")
                if re.fullmatch(r"[A-Za-z0-9+/=_-]{40,}", body_ascii.strip()):
                    score += 2
                    reasons.append("body looks encoded")
                if score >= 3:
                    suspicious.append(
                        {
                            "frame.number": row.get("frame.number"),
                            "tcp.stream": row.get("tcp.stream"),
                            "ip.src": row.get("ip.src"),
                            "ip.dst": row.get("ip.dst"),
                            "method": row.get("http.request.method"),
                            "uri": uri,
                            "user_agent": ua,
                            "score": score,
                            "reasons": reasons,
                            "body_preview": body_ascii[:300],
                        }
                    )
            suspicious.sort(key=lambda item: int(item["score"]), reverse=True)
            return ok({"request_count": len(rows), "suspicious_count": len(suspicious), "detections": suspicious[:max_results]})
        except Exception as exc:
            return err(f"webshell_traffic_detect failed: {exc}")

    @mcp.tool()
    def bluetooth_obex_extract(file_path: str, output_dir: str = "", timeout_seconds: int = 120, max_results: int = 200) -> Dict[str, object]:
        """Extract OBEX names and body-like payloads from Bluetooth captures, writing body chunks when possible."""
        try:
            if TSHARK_EXE is None:
                return err("bluetooth_obex_extract requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_results, 1, 5000)
            completed = _run_tshark(
                file_path,
                [
                    "-Y",
                    "obex",
                    "-T",
                    "fields",
                    "-E",
                    "header=y",
                    "-E",
                    "separator=\t",
                    "-e",
                    "frame.number",
                    "-e",
                    "obex.opcode",
                    "-e",
                    "obex.resp_code",
                    "-e",
                    "obex.pkt_len",
                    "-e",
                    "obex.header.value.unicode",
                    "-e",
                    "obex.header.value.byte_sequence",
                    "-e",
                    "obex.length",
                    "-e",
                    "obex.connection_id",
                ],
                timeout_seconds,
            )
            if completed.returncode != 0:
                return _tool_failure("tshark obex extraction failed", {"stdout": completed.stdout, "stderr": completed.stderr})
            rows = _parse_tsv(completed.stdout)
            destination = None
            if output_dir:
                from pathlib import Path
                destination = Path(output_dir).expanduser().resolve()
                destination.mkdir(parents=True, exist_ok=True)
            extracted: list[dict[str, object]] = []
            for index, row in enumerate(rows[:max_results]):
                hex_payload = (row.get("obex.header.value.byte_sequence", "") or "").replace(":", "")
                payload_info = _hex_to_preview(hex_payload) if hex_payload else {"hex": "", "ascii": "", "base64": ""}
                item: dict[str, object] = {
                    "frame.number": row.get("frame.number"),
                    "connection_id": row.get("obex.connection_id"),
                    "opcode": row.get("obex.opcode"),
                    "response_code": row.get("obex.resp_code"),
                    "packet_length": row.get("obex.pkt_len"),
                    "name": row.get("obex.header.value.unicode"),
                    "declared_length": row.get("obex.length"),
                    "payload_preview": payload_info,
                }
                if destination and hex_payload:
                    out_path = destination / f"obex_frame_{row.get('frame.number', index)}.bin"
                    out_path.write_bytes(bytes.fromhex(hex_payload))
                    item["output_path"] = str(out_path)
                extracted.append(item)
            return ok({"record_count": len(rows), "extracted": extracted})
        except Exception as exc:
            return err(f"bluetooth_obex_extract failed: {exc}")
