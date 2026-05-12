from __future__ import annotations

import collections
import bz2
import difflib
import fnmatch
import gzip
import hashlib
import lzma
import math
import mimetypes
import re
import shutil
import zlib
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count

try:
    from charset_normalizer import from_bytes as charset_normalizer_from_bytes

    HAS_CHARSET_NORMALIZER = True
except Exception:
    charset_normalizer_from_bytes = None  # type: ignore[assignment]
    HAS_CHARSET_NORMALIZER = False

try:
    import chardet

    HAS_CHARDET = True
except Exception:
    chardet = None  # type: ignore[assignment]
    HAS_CHARDET = False


EXTERNAL_STRINGS_COMMAND = shutil.which("strings")

MAGIC_SIGNATURES: tuple[tuple[str, bytes, str], ...] = (
    ("zip_local_header", b"PK\x03\x04", "ZIP local header / Office Open XML / APK / JAR"),
    ("zip_central_header", b"PK\x01\x02", "ZIP central directory"),
    ("zip_eocd", b"PK\x05\x06", "ZIP end of central directory"),
    ("rar4", b"Rar!\x1a\x07\x00", "RAR version 4"),
    ("rar5", b"Rar!\x1a\x07\x01\x00", "RAR version 5"),
    ("7z", b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    ("gzip", b"\x1f\x8b\x08", "GZIP stream"),
    ("bzip2", b"BZh", "BZip2 stream"),
    ("xz", b"\xfd7zXZ\x00", "XZ stream"),
    ("png", b"\x89PNG\r\n\x1a\n", "PNG image"),
    ("jpeg", b"\xff\xd8\xff", "JPEG image"),
    ("gif87a", b"GIF87a", "GIF image"),
    ("gif89a", b"GIF89a", "GIF image"),
    ("pdf", b"%PDF-", "PDF document"),
    ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document"),
    ("elf", b"\x7fELF", "ELF executable"),
    ("pe_mz", b"MZ", "PE/EXE header"),
    ("sqlite3", b"SQLite format 3\x00", "SQLite database"),
)

BOM_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("utf-8-sig", b"\xef\xbb\xbf"),
    ("utf-32-be", b"\x00\x00\xfe\xff"),
    ("utf-32-le", b"\xff\xfe\x00\x00"),
    ("utf-16-be", b"\xfe\xff"),
    ("utf-16-le", b"\xff\xfe"),
)
CARVE_SIGNATURE_NAMES = {
    "zip_local_header",
    "rar4",
    "rar5",
    "7z",
    "gzip",
    "bzip2",
    "xz",
    "png",
    "jpeg",
    "gif87a",
    "gif89a",
    "pdf",
    "ole",
    "elf",
    "sqlite3",
}
INTERESTING_STRING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("flag_like", re.compile(r"(?:flag|ctf|key|dasctf|actf|pctf|hfctf|hitcon)\{[^{}\r\n]{0,256}\}", re.IGNORECASE)),
    ("url", re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)),
    ("powershell", re.compile(r"powershell(?:\.exe)?", re.IGNORECASE)),
    ("cmd", re.compile(r"\bcmd(?:\.exe)?\b", re.IGNORECASE)),
    ("windows_path", re.compile(r"[A-Za-z]:\\[^\s\"'<>]+")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
)


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "strings_command": EXTERNAL_STRINGS_COMMAND is not None,
        "charset_normalizer": HAS_CHARSET_NORMALIZER,
        "chardet": HAS_CHARDET,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "file_hash": True,
        "file_analyze": True,
        "file_entropy_map": True,
        "file_signature_scan": True,
        "file_hex_dump": True,
        "file_xor_probe": True,
        "file_xor_apply": True,
        "file_carve_embedded": True,
        "text_guess_encoding": True,
        "text_transcode_file": True,
        "text_diff": True,
        "file_diff": True,
        "file_info": True,
        "read_text_file": True,
        "list_directory": True,
        "search_in_file": True,
        "search_in_file_binary_mode": True,
        "extract_strings": True,
        "search_strings_in_file": True,
    }


def _build_line_match(lines: List[str], index: int, context_lines: int) -> Dict[str, object]:
    entry: Dict[str, object] = {
        "line_number": index + 1,
        "line": lines[index],
    }
    if context_lines > 0:
        entry["context_before"] = lines[max(0, index - context_lines) : index]
        entry["context_after"] = lines[index + 1 : index + 1 + context_lines]
    return entry


def _preview_bytes(chunk: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)


def _extract_strings_entries(
    data: bytes,
    min_length: int,
    include_unicode: bool,
    unique: bool,
    max_results: int,
) -> tuple[List[Dict[str, object]], bool]:
    patterns = [
        ("ascii", re.compile(rb"[\x20-\x7e\t]{%d,}" % min_length), "ascii"),
    ]
    if include_unicode:
        patterns.extend(
            [
                ("utf-16le", re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_length), "utf-16le"),
                ("utf-16be", re.compile(rb"(?:\x00[\x20-\x7e\t]){%d,}" % min_length), "utf-16be"),
            ]
        )

    collected: List[Dict[str, object]] = []
    seen: set[str] = set()
    truncated = False

    for encoding_name, pattern, decoder in patterns:
        for match in pattern.finditer(data):
            text = match.group(0).decode(decoder, errors="ignore").strip("\x00")
            if not text:
                continue
            if unique and text in seen:
                continue
            seen.add(text)
            collected.append(
                {
                    "offset": match.start(),
                    "encoding": encoding_name,
                    "length": len(text),
                    "text": text,
                }
            )

    collected.sort(key=lambda item: (int(item["offset"]), str(item["encoding"]), str(item["text"])))
    if len(collected) > max_results:
        collected = collected[:max_results]
        truncated = True
    return collected, truncated


def _search_binary_matches(
    data: bytes,
    needle: bytes,
    ignore_case: bool,
    max_matches: int,
    context_bytes: int,
) -> List[Dict[str, object]]:
    if not needle:
        raise ValueError("pattern encodes to an empty byte sequence")

    haystack = data.lower() if ignore_case else data
    search_needle = needle.lower() if ignore_case else needle
    matches: List[Dict[str, object]] = []
    start = 0

    while len(matches) < max_matches:
        offset = haystack.find(search_needle, start)
        if offset < 0:
            break

        preview_start = max(0, offset - context_bytes)
        preview_end = min(len(data), offset + len(needle) + context_bytes)
        excerpt = data[preview_start:preview_end]
        matches.append(
            {
                "byte_offset": offset,
                "match_size": len(needle),
                "context_start": preview_start,
                "context_end": preview_end,
                "context_preview": _preview_bytes(excerpt),
                "context_hex": excerpt.hex(),
            }
        )
        start = offset + 1

    return matches


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    frequencies = collections.Counter(data)
    total = len(data)
    entropy = 0.0
    for count in frequencies.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def _byte_ratios(data: bytes) -> Dict[str, float]:
    if not data:
        return {"printable_ratio": 0.0, "null_ratio": 0.0, "whitespace_ratio": 0.0}
    printable = sum(1 for byte in data if 32 <= byte <= 126 or byte in (9, 10, 13))
    null_count = data.count(0)
    whitespace = sum(1 for byte in data if byte in (9, 10, 13, 32))
    total = len(data)
    return {
        "printable_ratio": printable / total,
        "null_ratio": null_count / total,
        "whitespace_ratio": whitespace / total,
    }


def _scan_magic_signatures(data: bytes, max_hits: int) -> List[Dict[str, object]]:
    matches: List[Dict[str, object]] = []
    for name, signature, description in MAGIC_SIGNATURES:
        start = 0
        while len(matches) < max_hits:
            offset = data.find(signature, start)
            if offset < 0:
                break
            matches.append(
                {
                    "name": name,
                    "description": description,
                    "offset": offset,
                    "signature_hex": signature.hex(),
                }
            )
            start = offset + 1
        if len(matches) >= max_hits:
            break
    matches.sort(key=lambda item: (int(item["offset"]), str(item["name"])))
    return matches[:max_hits]


def _hex_dump_lines(data: bytes, start_offset: int, width: int) -> List[str]:
    lines: List[str] = []
    for index in range(0, len(data), width):
        chunk = data[index : index + width]
        absolute_offset = start_offset + index
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
        lines.append(f"{absolute_offset:08x}  {hex_part:<{width * 3 - 1}}  {ascii_part}")
    return lines


def _analyze_extension_mismatch(path: Path, signature_hits: List[Dict[str, object]]) -> Optional[str]:
    if not signature_hits:
        return None
    first = next((item for item in signature_hits if int(item["offset"]) == 0), None)
    if first is None:
        return None
    extension_map = {
        "zip_local_header": {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub"},
        "rar4": {".rar"},
        "rar5": {".rar"},
        "7z": {".7z"},
        "gzip": {".gz", ".tgz"},
        "bzip2": {".bz2", ".tbz2"},
        "xz": {".xz", ".txz"},
        "png": {".png"},
        "jpeg": {".jpg", ".jpeg"},
        "gif87a": {".gif"},
        "gif89a": {".gif"},
        "pdf": {".pdf"},
        "ole": {".doc", ".xls", ".ppt", ".msi"},
        "elf": {"", ".elf", ".so", ".bin"},
        "pe_mz": {".exe", ".dll", ".sys", ".scr"},
        "sqlite3": {".sqlite", ".sqlite3", ".db"},
    }
    expected = extension_map.get(str(first["name"]))
    if expected is None:
        return None
    suffix = path.suffix.lower()
    if suffix in expected:
        return None
    return f"extension `{suffix or '<none>'}` does not match primary signature `{first['name']}`"


def _detect_bom(data: bytes) -> Optional[Dict[str, object]]:
    for encoding, signature in BOM_SIGNATURES:
        if data.startswith(signature):
            return {"encoding": encoding, "length": len(signature), "hex": signature.hex()}
    return None


def _human_size(size: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{size} B"


def _merge_signature_hits(*hit_groups: List[Dict[str, object]], max_hits: int) -> List[Dict[str, object]]:
    seen: set[tuple[str, int]] = set()
    merged: List[Dict[str, object]] = []
    for group in hit_groups:
        for hit in group:
            name = str(hit["name"])
            offset = int(hit["offset"])
            key = (name, offset)
            if key in seen:
                continue
            seen.add(key)
            merged.append(hit)
    merged.sort(key=lambda item: (int(item["offset"]), str(item["name"])))
    return merged[:max_hits]


def _suspicious_embedded_signatures(
    signature_hits: List[Dict[str, object]],
    archive_hint: Optional[Dict[str, object]] = None,
) -> List[Dict[str, object]]:
    embedded = [item for item in signature_hits if int(item["offset"]) > 0]
    archive_type = str((archive_hint or {}).get("archive_type") or "")
    if archive_type == "zip":
        allowed = {"zip_local_header", "zip_central_header", "zip_eocd"}
        return [item for item in embedded if str(item["name"]) not in allowed]
    return embedded


def _summarize_signature_hits(
    signature_hits: List[Dict[str, object]],
    archive_hint: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    counts = collections.Counter(str(hit["name"]) for hit in signature_hits)
    primary = next((item for item in signature_hits if int(item["offset"]) == 0), None)
    embedded = [item for item in signature_hits if int(item["offset"]) > 0]
    suspicious_embedded = _suspicious_embedded_signatures(signature_hits, archive_hint)
    return {
        "primary_signature": primary,
        "count": len(signature_hits),
        "embedded_count": len(embedded),
        "suspicious_embedded_count": len(suspicious_embedded),
        "counts_by_name": dict(sorted(counts.items())),
        "embedded_offsets": [int(item["offset"]) for item in embedded[:20]],
        "suspicious_embedded_offsets": [int(item["offset"]) for item in suspicious_embedded[:20]],
    }


def _interesting_string_hits(entries: List[Dict[str, object]], limit: int = 12) -> List[Dict[str, object]]:
    hits: List[Dict[str, object]] = []
    seen: set[tuple[int, str, str]] = set()
    for entry in entries:
        text = str(entry.get("text", ""))
        if not text:
            continue
        labels = [label for label, pattern in INTERESTING_STRING_PATTERNS if pattern.search(text)]
        if not labels:
            continue
        key = (int(entry.get("offset", 0)), str(entry.get("encoding", "unknown")), text[:160])
        if key in seen:
            continue
        seen.add(key)
        hits.append(
            {
                "offset": int(entry.get("offset", 0)),
                "encoding": str(entry.get("encoding", "unknown")),
                "labels": labels,
                "text": text[:200],
                "truncated": len(text) > 200,
            }
        )
        if len(hits) >= limit:
            break
    return hits


def _probe_common_compression(data: bytes, max_preview: int = 200) -> List[Dict[str, object]]:
    algorithms = (
        ("zlib", zlib.decompress),
        ("gzip", gzip.decompress),
        ("bz2", bz2.decompress),
        ("lzma", lzma.decompress),
    )
    candidates: List[Dict[str, object]] = []
    for name, decoder in algorithms:
        try:
            decoded = decoder(data)
        except Exception:
            continue
        preview_chunk = decoded[:max_preview]
        preview_ascii = _preview_bytes(preview_chunk)
        try:
            preview_text = preview_chunk.decode("utf-8")
        except Exception:
            preview_text = preview_chunk.decode("latin-1", errors="replace")
        candidates.append(
            {
                "algorithm": name,
                "decoded_size": len(decoded),
                "decoded_entropy": round(_shannon_entropy(decoded[: min(len(decoded), 65536)]), 6),
                "preview_text": preview_text.replace("\r", "\\r").replace("\n", "\\n")[:max_preview],
                "preview_ascii": preview_ascii,
                "preview_hex": preview_chunk.hex(),
            }
        )
    return candidates


def _archive_hint(path: Path) -> Optional[Dict[str, object]]:
    try:
        from tools.archive_tools import _detect_archive_type  # type: ignore

        archive_type = _detect_archive_type(path)
    except Exception:
        return None
    if archive_type == "unknown":
        return None
    return {"archive_type": archive_type}


def _primary_signature_name(signature_hits: List[Dict[str, object]]) -> str:
    primary = next((item for item in signature_hits if int(item["offset"]) == 0), None)
    return str(primary["name"]) if primary is not None else ""


def _pe_quick_hint(sample: bytes) -> Optional[Dict[str, object]]:
    if len(sample) < 64 or not sample.startswith(b"MZ"):
        return None
    e_lfanew = int.from_bytes(sample[0x3C:0x40], "little")
    result: Dict[str, object] = {"e_lfanew": e_lfanew, "pe_header_found": False}
    if e_lfanew < 0 or e_lfanew + 24 > len(sample):
        return result
    if sample[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return result
    machine = int.from_bytes(sample[e_lfanew + 4 : e_lfanew + 6], "little")
    section_count = int.from_bytes(sample[e_lfanew + 6 : e_lfanew + 8], "little")
    optional_magic = int.from_bytes(sample[e_lfanew + 24 : e_lfanew + 26], "little") if e_lfanew + 26 <= len(sample) else 0
    result.update(
        {
            "pe_header_found": True,
            "machine": f"0x{machine:04x}",
            "section_count": section_count,
            "optional_header_magic": f"0x{optional_magic:04x}",
            "architecture": {
                0x14C: "x86",
                0x8664: "x64",
                0x1C0: "ARM",
                0xAA64: "ARM64",
            }.get(machine, "unknown"),
        }
    )
    return result


def _elf_quick_hint(sample: bytes) -> Optional[Dict[str, object]]:
    if len(sample) < 20 or not sample.startswith(b"\x7fELF"):
        return None
    endian = "little" if sample[5] == 1 else "big" if sample[5] == 2 else "unknown"
    machine = None
    if endian != "unknown":
        machine = int.from_bytes(sample[18:20], endian)
    return {
        "class": {1: "32-bit", 2: "64-bit"}.get(sample[4], "unknown"),
        "endianness": endian,
        "os_abi": sample[7],
        "machine": machine,
    }


def _sqlite_quick_hint(sample: bytes) -> Optional[Dict[str, object]]:
    if len(sample) < 100 or not sample.startswith(b"SQLite format 3\x00"):
        return None
    page_size = int.from_bytes(sample[16:18], "big")
    if page_size == 1:
        page_size = 65536
    return {
        "page_size": page_size,
        "write_version": sample[18],
        "read_version": sample[19],
        "text_encoding": int.from_bytes(sample[56:60], "big"),
    }


def _pdf_quick_hint(sample: bytes, tail_window: bytes, tail: bytes) -> Optional[Dict[str, object]]:
    if not sample.startswith(b"%PDF-"):
        return None
    combined = sample[: min(len(sample), 262144)] + tail_window[: min(len(tail_window), 65536)]
    return {
        "stream_count": combined.count(b"stream"),
        "object_count": combined.count(b" obj"),
        "has_javascript_marker": b"/JavaScript" in combined or b"/JS" in combined,
        "has_openaction_marker": b"/OpenAction" in combined,
        "has_embeddedfile_marker": b"/EmbeddedFile" in combined,
        "tail_has_eof": b"%%EOF" in tail or b"%%EOF" in tail_window[-1024:],
    }


def _build_format_specific_hints(
    path: Path,
    sample: bytes,
    tail_window: bytes,
    tail: bytes,
    signature_hits: List[Dict[str, object]],
    archive_hint: Optional[Dict[str, object]],
    classification: Dict[str, object],
) -> List[Dict[str, object]]:
    hints: List[Dict[str, object]] = []
    suffix = path.suffix.lower()
    primary_name = _primary_signature_name(signature_hits)
    classes = {str(item) for item in classification.get("classes", [])}

    def add(family: str, summary: str, tools: List[str], details: Optional[Dict[str, object]] = None) -> None:
        if any(entry["family"] == family for entry in hints):
            return
        hints.append(
            {
                "family": family,
                "summary": summary,
                "recommended_tools": tools,
                "details": details or {},
            }
        )

    if archive_hint and archive_hint.get("archive_type") == "zip":
        if suffix in {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"}:
            kind = {
                ".docx": "Word OOXML document",
                ".docm": "macro-enabled Word OOXML document",
                ".xlsx": "Excel OOXML workbook",
                ".xlsm": "macro-enabled Excel OOXML workbook",
                ".pptx": "PowerPoint OOXML presentation",
                ".pptm": "macro-enabled PowerPoint OOXML presentation",
            }.get(suffix, "OOXML document")
            add(
                "office_ooxml",
                f"The file looks like a {kind}; pivot to the Office workflow rather than treating it like a raw ZIP blob.",
                ["office_analyze", "office_extract_text", "office_relationships", "office_extract_artifacts"],
                {"macro_enabled": suffix in {".docm", ".xlsm", ".pptm"}, "archive_type": "zip"},
            )
        else:
            add(
                "zip_container",
                "The file looks like a ZIP-family container, so high entropy is expected from compression.",
                ["archive_info", "archive_list", "zip_scan_headers", "zip_recover_entries"],
                {"archive_type": "zip"},
            )

    if primary_name == "ole" or suffix in {".doc", ".xls", ".ppt"}:
        add(
            "office_ole",
            "The file looks like a legacy OLE Office document or compound binary container.",
            ["office_analyze", "office_metadata", "office_extract_text", "office_extract_artifacts"],
            {},
        )

    if sample.startswith(b"{\\rtf") or suffix == ".rtf":
        add(
            "office_rtf",
            "The file looks like RTF; inspect it for hidden fields, DDE, or suspicious command strings.",
            ["office_analyze", "read_text_file", "search_in_file"],
            {},
        )

    pdf_hint = _pdf_quick_hint(sample, tail_window, tail)
    if pdf_hint is not None:
        add(
            "pdf",
            "The file looks like a PDF; use PDF-specific extraction instead of generic carving first.",
            ["pdf_extract_text", "pdf_extract_streams", "file_hex_dump"],
            pdf_hint,
        )

    pe_hint = _pe_quick_hint(sample)
    if pe_hint is not None:
        add(
            "pe",
            "The file looks like a PE executable; switch to PE triage rather than text-oriented workflows.",
            ["pe_info", "file_hex_dump", "extract_strings"],
            pe_hint,
        )

    elf_hint = _elf_quick_hint(sample)
    if elf_hint is not None:
        add(
            "elf",
            "The file looks like an ELF executable or shared object.",
            ["elf_info", "file_hex_dump", "extract_strings"],
            elf_hint,
        )

    sqlite_hint = _sqlite_quick_hint(sample)
    if sqlite_hint is not None:
        add(
            "sqlite",
            "The file looks like a SQLite database; query it directly instead of treating it like an opaque blob.",
            ["sqlite_tables", "sqlite_query", "sqlite_search", "sqlite_dump_blob"],
            sqlite_hint,
        )

    if primary_name in {"png", "jpeg", "gif87a", "gif89a"}:
        add(
            "image",
            "The file looks like an image; if the challenge is still suspicious, pivot to image stego and metadata tooling.",
            ["image_info", "image_basic_analyze", "image_lsb_scan", "image_append_extract"],
            {"primary_signature": primary_name},
        )

    if "plain_text_like" in classes:
        add(
            "text",
            "The sample looks text-heavy; text search, regex, and encoding tools are likely the fastest path.",
            ["read_text_file", "search_in_file", "regex_match", "text_guess_encoding"],
            {},
        )

    return hints


def _container_like_for_triage(
    archive_hint: Optional[Dict[str, object]],
    primary_signature: str,
    format_hints: List[Dict[str, object]],
) -> bool:
    if archive_hint is not None:
        return True
    if primary_signature in {"png", "jpeg", "gif87a", "gif89a", "pdf", "ole", "sqlite3", "pe_mz", "elf"}:
        return True
    return any(hint["family"] in {"office_ooxml", "office_ole", "office_rtf", "pdf", "pe", "elf", "sqlite", "image"} for hint in format_hints)


def _build_triage_summary(
    *,
    path: Path,
    classification: Dict[str, object],
    signature_summary: Dict[str, object],
    suspicious_embedded_hits: List[Dict[str, object]],
    extension_warning: Optional[str],
    zip_analysis: Optional[Dict[str, object]],
    format_hints: List[Dict[str, object]],
    entropy: float,
    printable_ratio: float,
) -> Dict[str, object]:
    key_points: List[str] = []
    priority = "routine"

    if format_hints:
        key_points.append(str(format_hints[0]["summary"]))
    else:
        key_points.append(str(classification.get("summary", "mixed binary data")))

    if extension_warning:
        key_points.append("The file extension does not match the leading signature.")
        priority = "high"

    if suspicious_embedded_hits:
        key_points.append(f"{len(suspicious_embedded_hits)} suspicious embedded signature(s) were found away from offset 0.")
        priority = "high"

    if zip_analysis and not zip_analysis.get("error"):
        structure_summary = zip_analysis.get("structure_summary") or {}
        anomaly_count = int(structure_summary.get("entry_anomaly_count", 0) or 0)
        if anomaly_count:
            key_points.append(f"ZIP structure anomalies were detected in {anomaly_count} entrie(s).")
            priority = "high"

    if entropy >= 7.7 and priority != "high" and not format_hints:
        key_points.append("High entropy suggests compression, encryption, or packed content.")
        priority = "interesting"
    elif printable_ratio >= 0.92 and priority == "routine":
        key_points.append("The sample is text-heavy, so string and regex workflows should work well.")

    dominant = str((format_hints[0]["family"] if format_hints else classification.get("summary") or "unknown"))
    headline = key_points[0] if key_points else f"Triage complete for {path.name}."
    return {
        "priority": priority,
        "dominant_interpretation": dominant,
        "headline": headline,
        "key_points": key_points[:6],
    }


def _build_follow_up_tools(
    *,
    signature_hits: List[Dict[str, object]],
    suspicious_embedded_hits: List[Dict[str, object]],
    extension_warning: Optional[str],
    entropy: float,
    printable_ratio: float,
    zip_analysis: Optional[Dict[str, object]],
    encoding_candidates: List[Dict[str, object]],
    interesting_strings: List[Dict[str, object]],
    format_hints: List[Dict[str, object]],
    container_like: bool,
) -> List[Dict[str, object]]:
    follow_ups: List[Dict[str, object]] = []

    def add(tool: str, reason: str) -> None:
        if any(item["tool"] == tool for item in follow_ups):
            return
        follow_ups.append({"tool": tool, "reason": reason})

    if extension_warning:
        add("file_signature_scan", "The extension does not match the primary magic signature.")
    if suspicious_embedded_hits:
        add("file_carve_embedded", "Embedded signatures suggest appended or concatenated payloads.")
        add("file_hex_dump", "Inspect the offsets where nested signatures were found.")
    if entropy >= 7.7 and not container_like:
        add("file_entropy_map", "High entropy suggests compression, encryption, or packed content.")
        add("file_xor_probe", "CTF files with high entropy are sometimes short-key XOR wrappers.")
    if printable_ratio >= 0.92:
        add("search_in_file", "The sample looks text-heavy, so targeted searches are likely effective.")
    if zip_analysis and not zip_analysis.get("error"):
        structure_summary = zip_analysis.get("structure_summary") or {}
        if structure_summary and structure_summary.get("entry_anomaly_count", 0):
            add("zip_scan_headers", "ZIP structural anomalies were detected.")
            add("zip_recover_entries", "Recovery may still succeed even if the central directory is damaged.")
        elif zip_analysis.get("encrypted_entries", 0):
            add("zip_password_probe", "The ZIP container appears encrypted.")
    best_encoding = encoding_candidates[0] if encoding_candidates else None
    if printable_ratio >= 0.85 and best_encoding and str(best_encoding.get("encoding", "")).lower() not in {"utf-8", "utf-8-sig"}:
        add("text_transcode_file", "The sample likely uses a non-UTF-8 text encoding.")
    if interesting_strings:
        add("extract_strings", "Interesting printable content was found; extracting more strings may reveal the flag or hints.")
    for hint in format_hints:
        family = str(hint.get("family", ""))
        summary = str(hint.get("summary", ""))
        for tool in hint.get("recommended_tools", []):
            tool_name = str(tool)
            if family == "text" and printable_ratio < 0.7:
                continue
            add(tool_name, summary)

    if not follow_ups:
        add("file_signature_scan", "No single anomaly dominated; scan for embedded signatures next.")
        add("file_hex_dump", "Inspect offsets manually if the file still looks suspicious.")
    return follow_ups


def _summarize_entropy_chunks(chunks: List[Dict[str, object]]) -> Dict[str, object]:
    transitions: List[Dict[str, object]] = []
    for previous, current in zip(chunks, chunks[1:]):
        delta = round(float(current["entropy"]) - float(previous["entropy"]), 6)
        if abs(delta) >= 1.25:
            transitions.append(
                {
                    "from_index": int(previous["index"]),
                    "to_index": int(current["index"]),
                    "delta": delta,
                    "from_start": int(previous["start"]),
                    "to_start": int(current["start"]),
                }
            )

    high_entropy = [
        {
            "index": int(chunk["index"]),
            "start": int(chunk["start"]),
            "end": int(chunk["end"]),
            "entropy": float(chunk["entropy"]),
        }
        for chunk in chunks
        if float(chunk["entropy"]) >= 7.5
    ][:20]
    low_entropy = [
        {
            "index": int(chunk["index"]),
            "start": int(chunk["start"]),
            "end": int(chunk["end"]),
            "entropy": float(chunk["entropy"]),
        }
        for chunk in chunks
        if float(chunk["entropy"]) <= 2.5
    ][:20]
    signature_chunks = [
        {
            "index": int(chunk["index"]),
            "start": int(chunk["start"]),
            "hits": chunk["signature_hits"],
        }
        for chunk in chunks
        if chunk["signature_hits"]
    ][:20]
    return {
        "high_entropy_chunks": high_entropy,
        "low_entropy_chunks": low_entropy,
        "signature_chunks": signature_chunks,
        "abrupt_transitions": transitions[:20],
    }


def _segment_entropy(data: bytes, segment_count: int) -> List[Dict[str, object]]:
    if not data:
        return []
    segment_count = max(1, min(segment_count, len(data)))
    chunk_size = math.ceil(len(data) / segment_count)
    segments: List[Dict[str, object]] = []
    for index in range(0, len(data), chunk_size):
        chunk = data[index : index + chunk_size]
        segments.append(
            {
                "index": len(segments),
                "start": index,
                "end": index + len(chunk),
                "size": len(chunk),
                "entropy": round(_shannon_entropy(chunk), 6),
            }
        )
    return segments


def _top_byte_frequencies(data: bytes, limit: int) -> List[Dict[str, object]]:
    if not data:
        return []
    counter = collections.Counter(data)
    total = len(data)
    results: List[Dict[str, object]] = []
    for value, count in counter.most_common(limit):
        results.append(
            {
                "byte": value,
                "hex": f"{value:02x}",
                "count": count,
                "ratio": round(count / total, 6),
                "ascii": chr(value) if 32 <= value <= 126 else ".",
            }
        )
    return results


def _longest_byte_run(data: bytes, target: int) -> Dict[str, int]:
    best_start = -1
    best_length = 0
    current_start = -1
    current_length = 0
    for index, value in enumerate(data):
        if value == target:
            if current_start < 0:
                current_start = index
                current_length = 1
            else:
                current_length += 1
            if current_length > best_length:
                best_start = current_start
                best_length = current_length
        else:
            current_start = -1
            current_length = 0
    return {"start": best_start, "length": best_length}


def _decode_text_preview(data: bytes, bom_info: Optional[Dict[str, object]]) -> Optional[Dict[str, object]]:
    candidates: List[str] = []
    if bom_info:
        candidates.append(str(bom_info["encoding"]))
    candidates.extend(["utf-8", "utf-16-le", "utf-16-be"])

    seen: set[str] = set()
    for encoding in candidates:
        if encoding in seen:
            continue
        seen.add(encoding)
        try:
            text = data.decode(encoding)
        except Exception:
            continue
        preview = text.replace("\r", "\\r").replace("\n", "\\n")
        return {"encoding": encoding, "text": preview[:400], "truncated": len(preview) > 400}
    return None


def _classify_file_sample(
    path: Path,
    signature_hits: List[Dict[str, object]],
    ratios: Dict[str, float],
    entropy: float,
    bom_info: Optional[Dict[str, object]],
) -> Dict[str, object]:
    primary_hit = next((item for item in signature_hits if int(item["offset"]) == 0), None)
    classes: List[str] = []
    if primary_hit is not None:
        classes.append(f"signature:{primary_hit['name']}")
    if bom_info is not None:
        classes.append("bom_text")
    if ratios["printable_ratio"] >= 0.92 and ratios["null_ratio"] < 0.02:
        classes.append("plain_text_like")
    elif ratios["null_ratio"] >= 0.2:
        classes.append("null_heavy_binary_or_utf16")
    else:
        classes.append("binary_or_mixed")
    if entropy >= 7.7:
        classes.append("high_entropy")
    elif entropy <= 4.0:
        classes.append("low_entropy")

    summary = "mixed binary data"
    if "plain_text_like" in classes:
        summary = "likely plain text or structured text"
    elif primary_hit is not None:
        summary = f"starts with {primary_hit['description']}"
    elif "high_entropy" in classes:
        summary = "likely compressed, encrypted, or packed binary data"
    elif path.suffix.lower() in {".txt", ".json", ".xml", ".csv", ".ini"}:
        summary = "extension suggests text, but content is mixed"

    return {"summary": summary, "classes": classes}


def _analyze_zip_container(path: Path, max_entries: int) -> Optional[Dict[str, object]]:
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            names_preview = [info.filename for info in infos[:max_entries]]
            encrypted_entries = sum(1 for info in infos if info.flag_bits & 0x1)
        zip_notes: List[str] = []
        try:
            from tools.archive_tools import _scan_zip_headers  # type: ignore

            structure = _scan_zip_headers(path, max_entries)
            entry_anomalies = sum(1 for entry in structure["entries"] if entry.get("anomalies"))
            if entry_anomalies:
                zip_notes.append(f"{entry_anomalies} entries have local/central header inconsistencies")
            if structure.get("anomalies"):
                zip_notes.append("container-level anomalies detected")
            structure_summary = {
                "entry_count": structure["entry_count"],
                "entry_anomaly_count": entry_anomalies,
                "container_anomalies": structure.get("anomalies", []),
            }
        except Exception:
            structure_summary = None

        return {
            "entry_count": len(infos),
            "encrypted_entries": encrypted_entries,
            "names_preview": names_preview,
            "structure_summary": structure_summary,
            "notes": zip_notes,
        }
    except Exception as exc:
        return {"error": str(exc)}


def _build_analysis_recommendations(
    path: Path,
    entropy: float,
    signature_hits: List[Dict[str, object]],
    suspicious_embedded_hits: List[Dict[str, object]],
    extension_warning: Optional[str],
    zip_analysis: Optional[Dict[str, object]],
    printable_ratio: float,
) -> List[str]:
    recommendations: List[str] = []
    if extension_warning:
        recommendations.append("The file extension does not match the primary signature; verify whether it was renamed.")
    if suspicious_embedded_hits:
        recommendations.append("Embedded signatures were found away from offset 0; check for concatenated files, appended payloads, or carved content.")
    if entropy >= 7.7:
        recommendations.append("High entropy suggests compression, encryption, or packed data; inspect archives, encrypted containers, or encoded payloads.")
    if printable_ratio >= 0.92:
        recommendations.append("The sample looks text-heavy; use read_text_file, search_in_file, or regex tools next.")
    if zip_analysis and not zip_analysis.get("error"):
        structure_summary = zip_analysis.get("structure_summary") or {}
        if structure_summary and structure_summary.get("entry_anomaly_count", 0):
            recommendations.append("ZIP structure anomalies were detected; use zip_scan_headers or zip_recover_entries for deeper recovery.")
        elif zip_analysis.get("encrypted_entries", 0):
            recommendations.append("ZIP entries are marked encrypted; try zip_password_probe, archive_extract with a password, or bkcrack if it is ZipCrypto.")
    if not recommendations:
        recommendations.append("No obvious anomaly was detected; inspect strings, hex offsets, and file signatures for deeper triage.")
    return recommendations


def _score_text_candidate(text: str) -> float:
    if not text:
        return float("-inf")
    total = len(text)
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    whitespace = sum(1 for char in text if char.isspace())
    alpha = sum(1 for char in text if char.isalpha())
    digits = sum(1 for char in text if char.isdigit())
    cjk = sum(1 for char in text if "\u4e00" <= char <= "\u9fff")
    controls = sum(1 for char in text if ord(char) < 32 and char not in "\r\n\t")
    common = sum(text.count(token) for token in (" the ", "flag", "ctf", "{", "}", "<", ">", "http", "PK"))
    score = 0.0
    score += (printable / total) * 5.0
    score += (whitespace / total) * 1.5
    score += (alpha / total) * 2.0
    score += (digits / total) * 0.5
    score += (cjk / total) * 2.0
    score += min(common, 10) * 0.25
    score -= (controls / total) * 8.0
    return score


def _score_decoded_bytes(decoded: bytes) -> float:
    if not decoded:
        return float("-inf")
    total = len(decoded)
    printable = sum(1 for value in decoded if 32 <= value <= 126 or value in (9, 10, 13))
    alpha = sum(1 for value in decoded if 65 <= value <= 90 or 97 <= value <= 122)
    digits = sum(1 for value in decoded if 48 <= value <= 57)
    spaces = sum(1 for value in decoded if value in (9, 10, 13, 32))
    controls = sum(1 for value in decoded if value < 32 and value not in (9, 10, 13))
    high_bytes = sum(1 for value in decoded if value >= 128)
    punctuation = sum(1 for value in decoded if value in b"_-{}[]():;,.!?/@\\'\"")
    text = decoded.decode("latin-1", errors="ignore").lower()
    keyword_bonus = sum(text.count(token) for token in ("flag", "ctf", "the", "http", "zip", "png"))
    score = 0.0
    score += (printable / total) * 6.0
    score += (alpha / total) * 3.0
    score += (digits / total) * 1.0
    score += (spaces / total) * 1.5
    score += (punctuation / total) * 1.0
    score += min(keyword_bonus, 20) * 0.2
    score -= (controls / total) * 12.0
    score -= (high_bytes / total) * 4.0
    return score


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("key cannot be empty")
    return bytes(data[index] ^ key[index % len(key)] for index in range(len(data)))


def _ascii_key_preview(key: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in key)


def _derive_repeating_xor_key_candidates(data: bytes, max_key_length: int, max_results: int) -> List[Dict[str, object]]:
    if not data:
        return []
    candidates: List[Dict[str, object]] = []
    for key_length in range(1, max_key_length + 1):
        key_bytes = bytearray()
        position_scores: List[float] = []
        for position in range(key_length):
            bucket = data[position::key_length]
            best_key = 0
            best_score = float("-inf")
            for candidate in range(256):
                decoded = bytes(value ^ candidate for value in bucket)
                score = _score_decoded_bytes(decoded)
                if score > best_score:
                    best_score = score
                    best_key = candidate
            key_bytes.append(best_key)
            position_scores.append(best_score)

        decoded_sample = _xor_bytes(data, bytes(key_bytes))
        overall_score = _score_decoded_bytes(decoded_sample)
        preview_text = decoded_sample.decode("utf-8", errors="ignore")
        if not preview_text:
            preview_text = decoded_sample.decode("latin-1", errors="ignore")
        candidates.append(
            {
                "key_length": key_length,
                "key_hex": bytes(key_bytes).hex(),
                "key_ascii": _ascii_key_preview(bytes(key_bytes)),
                "score": round(overall_score, 6),
                "position_scores": [round(score, 6) for score in position_scores],
                "preview": preview_text.replace("\r", "\\r").replace("\n", "\\n")[:400],
                "preview_truncated": len(preview_text) > 400,
            }
        )

    candidates.sort(key=lambda item: (float(item["score"]), -int(item["key_length"])), reverse=True)
    return candidates[:max_results]


def _signature_suffix(name: str) -> str:
    mapping = {
        "zip_local_header": ".zip",
        "zip_central_header": ".bin",
        "zip_eocd": ".bin",
        "rar4": ".rar",
        "rar5": ".rar",
        "7z": ".7z",
        "gzip": ".gz",
        "bzip2": ".bz2",
        "xz": ".xz",
        "png": ".png",
        "jpeg": ".jpg",
        "gif87a": ".gif",
        "gif89a": ".gif",
        "pdf": ".pdf",
        "ole": ".ole",
        "elf": ".elf",
        "pe_mz": ".exe",
        "sqlite3": ".sqlite3",
    }
    return mapping.get(name, ".bin")


def _guess_encoding_candidates(data: bytes, max_candidates: int) -> List[Dict[str, object]]:
    candidates: List[Dict[str, object]] = []
    seen: set[str] = set()

    bom_info = _detect_bom(data)
    if bom_info:
        encoding = str(bom_info["encoding"])
        try:
            text = data.decode(encoding)
            candidates.append(
                {
                    "encoding": encoding,
                    "source": "bom",
                    "confidence": 1.0,
                    "score": round(_score_text_candidate(text), 6),
                    "preview": text.replace("\r", "\\r").replace("\n", "\\n")[:300],
                    "preview_truncated": len(text) > 300,
                }
            )
            seen.add(encoding.lower())
        except Exception:
            pass

    if HAS_CHARSET_NORMALIZER and charset_normalizer_from_bytes is not None:
        try:
            matches = charset_normalizer_from_bytes(data)
            for match in matches[:max_candidates]:
                encoding = str(match.encoding or "").strip()
                if not encoding or encoding.lower() in seen:
                    continue
                text = str(match)
                coherence = getattr(match, "percent_coherence", 0.0) or 0.0
                candidates.append(
                    {
                        "encoding": encoding,
                        "source": "charset_normalizer",
                        "confidence": round(float(coherence) / 100.0, 6),
                        "score": round(_score_text_candidate(text), 6),
                        "preview": text.replace("\r", "\\r").replace("\n", "\\n")[:300],
                        "preview_truncated": len(text) > 300,
                    }
                )
                seen.add(encoding.lower())
        except Exception:
            pass

    if HAS_CHARDET and chardet is not None:
        try:
            guess = chardet.detect(data)
            encoding = str(guess.get("encoding") or "").strip()
            if encoding and encoding.lower() not in seen:
                text = data.decode(encoding, errors="replace")
                candidates.append(
                    {
                        "encoding": encoding,
                        "source": "chardet",
                        "confidence": round(float(guess.get("confidence") or 0.0), 6),
                        "score": round(_score_text_candidate(text), 6),
                        "preview": text.replace("\r", "\\r").replace("\n", "\\n")[:300],
                        "preview_truncated": len(text) > 300,
                    }
                )
                seen.add(encoding.lower())
        except Exception:
            pass

    for encoding in ("utf-8", "utf-8-sig", "gb18030", "gbk", "utf-16-le", "utf-16-be", "latin-1"):
        if encoding.lower() in seen:
            continue
        try:
            text = data.decode(encoding)
        except Exception:
            continue
        candidates.append(
            {
                "encoding": encoding,
                "source": "heuristic",
                "confidence": 0.0,
                "score": round(_score_text_candidate(text), 6),
                "preview": text.replace("\r", "\\r").replace("\n", "\\n")[:300],
                "preview_truncated": len(text) > 300,
            }
        )
        seen.add(encoding.lower())

    candidates.sort(key=lambda item: (float(item["score"]), float(item["confidence"])), reverse=True)
    return candidates[:max_candidates]


def register_file_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def file_hash(
        file_path: str,
        algorithm: Literal["md5", "sha1", "sha256", "sha512"] = "sha256",
        chunk_size: int = 1024 * 1024,
    ) -> Dict[str, object]:
        """Calculate the hash of a file."""
        try:
            path = ensure_file(file_path)
            if chunk_size <= 0:
                return err("chunk_size must be > 0")

            digest = getattr(hashlib, algorithm)()
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(chunk_size)
                    if not chunk:
                        break
                    digest.update(chunk)

            return ok(
                {
                    "file_path": str(path),
                    "algorithm": algorithm,
                    "digest": digest.hexdigest(),
                    "size": path.stat().st_size,
                }
            )
        except Exception as exc:
            return err(f"file_hash failed: {exc}")

    @mcp.tool()
    def file_analyze(
        file_path: str,
        sample_bytes: int = 262144,
        max_signature_hits: int = 50,
        min_string_length: int = 4,
        max_strings: int = 20,
        entropy_segments: int = 8,
        top_bytes: int = 12,
        max_encoding_candidates: int = 5,
    ) -> Dict[str, object]:
        """Perform a high-signal triage pass on a file.

        This is the primary entry point for suspicious files. It combines hashes,
        file-type classification, sample entropy, byte ratios, signature hits,
        string preview, BOM and encoding clues, ZIP-aware checks, and a short
        recommendation list for what to run next.
        """
        try:
            validate_count(sample_bytes, 64, 8_000_000)
            validate_count(max_signature_hits, 1, 500)
            validate_count(min_string_length, 1, 4096)
            validate_count(max_strings, 1, 500)
            validate_count(entropy_segments, 1, 128)
            validate_count(top_bytes, 1, 64)
            validate_count(max_encoding_candidates, 1, 20)

            path = ensure_file(file_path)
            stat = path.stat()
            mime_type, encoding_hint = mimetypes.guess_type(str(path))

            md5 = hashlib.md5()
            sha1 = hashlib.sha1()
            sha256 = hashlib.sha256()
            sample = b""
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    if len(sample) < sample_bytes:
                        remaining = sample_bytes - len(sample)
                        sample += chunk[:remaining]
                    md5.update(chunk)
                    sha1.update(chunk)
                    sha256.update(chunk)

            tail_window = b""
            tail_window_start = stat.st_size
            remaining_after_head = max(0, stat.st_size - len(sample))
            tail_window_size = min(sample_bytes, remaining_after_head)
            if tail_window_size > 0:
                with path.open("rb") as handle:
                    tail_window_start = stat.st_size - tail_window_size
                    handle.seek(tail_window_start)
                    tail_window = handle.read(tail_window_size)

            tail_size = min(64, stat.st_size)
            with path.open("rb") as handle:
                if tail_size:
                    handle.seek(max(0, stat.st_size - tail_size))
                    tail = handle.read(tail_size)
                else:
                    tail = b""

            head_signature_hits = [
                {**hit, "window": "head"} for hit in _scan_magic_signatures(sample, max_signature_hits)
            ]
            tail_signature_hits = [
                {**hit, "offset": int(hit["offset"]) + tail_window_start, "window": "tail"}
                for hit in _scan_magic_signatures(tail_window, max_signature_hits)
            ]
            signature_hits = _merge_signature_hits(head_signature_hits, tail_signature_hits, max_hits=max_signature_hits)
            archive_hint = _archive_hint(path)
            suspicious_embedded_hits = _suspicious_embedded_signatures(signature_hits, archive_hint)
            signature_summary = _summarize_signature_hits(signature_hits, archive_hint)

            string_pool_limit = max(max_strings * 5, 100)
            head_strings, head_strings_truncated = _extract_strings_entries(
                data=sample,
                min_length=min_string_length,
                include_unicode=True,
                unique=True,
                max_results=string_pool_limit,
            )
            tail_strings: List[Dict[str, object]] = []
            tail_strings_truncated = False
            if tail_window:
                tail_strings, tail_strings_truncated = _extract_strings_entries(
                    data=tail_window,
                    min_length=min_string_length,
                    include_unicode=True,
                    unique=True,
                    max_results=string_pool_limit,
                )
                tail_strings = [{**entry, "offset": int(entry["offset"]) + tail_window_start} for entry in tail_strings]

            combined_strings = head_strings + tail_strings
            combined_strings.sort(key=lambda item: (int(item["offset"]), str(item["encoding"]), str(item["text"])))
            unique_strings: List[Dict[str, object]] = []
            seen_strings: set[tuple[int, str, str]] = set()
            for entry in combined_strings:
                key = (int(entry["offset"]), str(entry["encoding"]), str(entry["text"]))
                if key in seen_strings:
                    continue
                seen_strings.add(key)
                unique_strings.append(entry)

            string_preview = unique_strings[:max_strings]
            strings_truncated = head_strings_truncated or tail_strings_truncated or len(unique_strings) > max_strings
            interesting_strings = _interesting_string_hits(unique_strings)
            ratios = _byte_ratios(sample)
            entropy = _shannon_entropy(sample)
            bom_info = _detect_bom(sample)
            extension_warning = _analyze_extension_mismatch(path, signature_hits)
            segment_entropy = _segment_entropy(sample, entropy_segments)
            top_byte_frequency = _top_byte_frequencies(sample, top_bytes)
            longest_null_run = _longest_byte_run(sample, 0)
            text_preview = _decode_text_preview(sample[: min(len(sample), 4096)], bom_info)
            encoding_candidates = _guess_encoding_candidates(sample[: min(len(sample), 65536)], max_encoding_candidates)
            classification = _classify_file_sample(path, signature_hits, ratios, entropy, bom_info)
            format_hints = _build_format_specific_hints(
                path=path,
                sample=sample,
                tail_window=tail_window,
                tail=tail,
                signature_hits=signature_hits,
                archive_hint=archive_hint,
                classification=classification,
            )
            container_like = _container_like_for_triage(archive_hint, _primary_signature_name(signature_hits), format_hints)
            zip_analysis = None
            if path.suffix.lower() in {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".epub"} or any(
                str(hit["name"]).startswith("zip_") for hit in signature_hits
            ):
                zip_analysis = _analyze_zip_container(path, 20)

            compression_probe: Dict[str, object]
            if 0 < stat.st_size <= min(2_000_000, sample_bytes * 8):
                compression_probe = {
                    "performed": True,
                    "input_size": stat.st_size,
                    "candidates": _probe_common_compression(path.read_bytes()),
                }
            else:
                compression_probe = {
                    "performed": False,
                    "skipped_reason": "file is larger than the lightweight triage compression probe threshold",
                }

            indicators: List[str] = []
            if entropy >= 7.5:
                indicators.append("high_entropy_sample")
            if ratios["null_ratio"] >= 0.1:
                indicators.append("many_null_bytes")
            if suspicious_embedded_hits:
                indicators.append("embedded_signature_detected")
            if extension_warning:
                indicators.append("extension_signature_mismatch")
            if ratios["printable_ratio"] >= 0.9 and ratios["null_ratio"] < 0.02:
                indicators.append("likely_plain_text")
            if bom_info is not None:
                indicators.append("bom_detected")
            if longest_null_run["length"] >= 16:
                indicators.append("long_null_run")
            if zip_analysis and not zip_analysis.get("error"):
                structure_summary = zip_analysis.get("structure_summary") or {}
                if structure_summary and structure_summary.get("entry_anomaly_count", 0):
                    indicators.append("container_structure_anomaly")

            follow_up_tools = _build_follow_up_tools(
                signature_hits=signature_hits,
                suspicious_embedded_hits=suspicious_embedded_hits,
                extension_warning=extension_warning,
                entropy=entropy,
                printable_ratio=ratios["printable_ratio"],
                zip_analysis=zip_analysis,
                encoding_candidates=encoding_candidates,
                interesting_strings=interesting_strings,
                format_hints=format_hints,
                container_like=container_like,
            )
            triage_summary = _build_triage_summary(
                path=path,
                classification=classification,
                signature_summary=signature_summary,
                suspicious_embedded_hits=suspicious_embedded_hits,
                extension_warning=extension_warning,
                zip_analysis=zip_analysis,
                format_hints=format_hints,
                entropy=entropy,
                printable_ratio=ratios["printable_ratio"],
            )

            return ok(
                {
                    "file_path": str(path),
                    "name": path.name,
                    "suffix": path.suffix,
                    "size": stat.st_size,
                    "size_human": _human_size(stat.st_size),
                    "mime_type": mime_type,
                    "encoding_hint": encoding_hint,
                    "hashes": {
                        "md5": md5.hexdigest(),
                        "sha1": sha1.hexdigest(),
                        "sha256": sha256.hexdigest(),
                    },
                    "classification": classification,
                    "sample_size": len(sample),
                    "analysis_windows": {
                        "head": {"start": 0, "length": len(sample)},
                        "tail": {"start": tail_window_start, "length": len(tail_window)} if tail_window else None,
                        "signature_scan_bytes": len(sample) + len(tail_window),
                    },
                    "entropy": round(entropy, 6),
                    "entropy_scope": "head_sample",
                    "entropy_segments": segment_entropy,
                    "byte_ratios": {key: round(value, 6) for key, value in ratios.items()},
                    "unique_byte_count": len(set(sample)),
                    "top_byte_frequency": top_byte_frequency,
                    "longest_null_run": longest_null_run,
                    "bom": bom_info,
                    "archive_hint": archive_hint,
                    "head_hex": sample[:64].hex(),
                    "head_ascii": _preview_bytes(sample[:64]),
                    "head_dump": _hex_dump_lines(sample[: min(64, len(sample))], 0, 16),
                    "tail_hex": tail.hex(),
                    "tail_ascii": _preview_bytes(tail),
                    "tail_dump": _hex_dump_lines(tail, max(0, stat.st_size - len(tail)), 16),
                    "signature_hits": signature_hits,
                    "signature_summary": signature_summary,
                    "embedded_signatures": [hit for hit in signature_hits if int(hit["offset"]) > 0],
                    "suspicious_embedded_signatures": suspicious_embedded_hits,
                    "string_preview": string_preview,
                    "string_preview_truncated": strings_truncated,
                    "string_summary": {
                        "analyzed_string_count": len(unique_strings),
                        "preview_count": len(string_preview),
                        "encoding_counts": dict(collections.Counter(str(entry["encoding"]) for entry in unique_strings)),
                        "interesting_hits": interesting_strings,
                    },
                    "text_preview": text_preview,
                    "encoding_candidates": encoding_candidates,
                    "compression_probe": compression_probe,
                    "zip_analysis": zip_analysis,
                    "format_hints": format_hints,
                    "triage_summary": triage_summary,
                    "indicators": indicators,
                    "extension_warning": extension_warning,
                    "recommendations": _build_analysis_recommendations(
                        path=path,
                        entropy=entropy,
                        signature_hits=signature_hits,
                        suspicious_embedded_hits=suspicious_embedded_hits,
                        extension_warning=extension_warning,
                        zip_analysis=zip_analysis,
                        printable_ratio=ratios["printable_ratio"],
                    ),
                    "follow_up_tools": follow_up_tools,
                    "created_at": datetime.fromtimestamp(stat.st_ctime).astimezone().isoformat(),
                    "modified_at": datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(),
                    "accessed_at": datetime.fromtimestamp(stat.st_atime).astimezone().isoformat(),
                }
            )
        except Exception as exc:
            return err(f"file_analyze failed: {exc}")

    @mcp.tool()
    def file_entropy_map(
        file_path: str,
        chunk_size: int = 4096,
        max_chunks: int = 256,
    ) -> Dict[str, object]:
        """Calculate chunk-by-chunk entropy to find packed or mixed regions.

        Use this after file_analyze when you suspect the file is partially
        encrypted, appended, padded, or stitched together from multiple payloads.
        """
        try:
            validate_count(chunk_size, 64, 8_000_000)
            validate_count(max_chunks, 1, 5000)
            path = ensure_file(file_path)
            chunks: List[Dict[str, object]] = []
            with path.open("rb") as handle:
                index = 0
                while index < max_chunks:
                    data = handle.read(chunk_size)
                    if not data:
                        break
                    start = index * chunk_size
                    chunks.append(
                        {
                            "index": index,
                            "start": start,
                            "end": start + len(data),
                            "size": len(data),
                            "entropy": round(_shannon_entropy(data), 6),
                            "printable_ratio": round(_byte_ratios(data)["printable_ratio"], 6),
                            "signature_hits": _scan_magic_signatures(data, 5),
                        }
                    )
                    index += 1

            if not chunks:
                return ok({"file_path": str(path), "chunk_size": chunk_size, "count": 0, "chunks": []})

            entropies = [float(chunk["entropy"]) for chunk in chunks]
            chunk_summary = _summarize_entropy_chunks(chunks)
            recommendations: List[str] = []
            if chunk_summary["abrupt_transitions"]:
                recommendations.append("Large entropy jumps suggest stitched sections, appended payloads, or partially encrypted regions.")
            if chunk_summary["signature_chunks"]:
                recommendations.append("Magic signatures were found inside specific chunks; inspect those offsets with file_hex_dump or carve them.")
            if chunk_summary["high_entropy_chunks"]:
                recommendations.append("High-entropy chunks may contain compressed or encrypted data.")
            if not recommendations:
                recommendations.append("Entropy distribution looks fairly uniform; continue with strings, signatures, or format-specific analysis.")
            return ok(
                {
                    "file_path": str(path),
                    "chunk_size": chunk_size,
                    "count": len(chunks),
                    "truncated": len(chunks) == max_chunks,
                    "summary": {
                        "min_entropy": round(min(entropies), 6),
                        "max_entropy": round(max(entropies), 6),
                        "average_entropy": round(sum(entropies) / len(entropies), 6),
                    },
                    "chunk_summary": chunk_summary,
                    "recommendations": recommendations,
                    "chunks": chunks,
                }
            )
        except Exception as exc:
            return err(f"file_entropy_map failed: {exc}")

    @mcp.tool()
    def file_signature_scan(
        file_path: str,
        scan_limit_bytes: int = 2_000_000,
        max_hits: int = 100,
    ) -> Dict[str, object]:
        """Scan a file for common magic signatures and embedded file headers.

        This is useful when you think a blob contains another file inside it,
        such as a ZIP appended to an image or a document hidden in a binary.
        """
        try:
            validate_count(scan_limit_bytes, 1, 64_000_000)
            validate_count(max_hits, 1, 1000)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                data = handle.read(scan_limit_bytes)
            hits = _scan_magic_signatures(data, max_hits)
            summary = _summarize_signature_hits(hits, _archive_hint(path))
            return ok(
                {
                    "file_path": str(path),
                    "scan_limit_bytes": scan_limit_bytes,
                    "scanned_bytes": len(data),
                    "count": len(hits),
                    "summary": summary,
                    "hits": hits,
                }
            )
        except Exception as exc:
            return err(f"file_signature_scan failed: {exc}")

    @mcp.tool()
    def file_hex_dump(
        file_path: str,
        start_offset: int = 0,
        length: int = 256,
        width: int = 16,
    ) -> Dict[str, object]:
        """Read a focused hex dump slice from a file.

        Use this to inspect specific offsets after file_analyze, signature_scan,
        or entropy_map points you at an interesting region.
        """
        try:
            if start_offset < 0:
                return err("start_offset must be >= 0")
            validate_count(length, 1, 200000)
            validate_count(width, 4, 64)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                handle.seek(start_offset)
                data = handle.read(length)
            return ok(
                {
                    "file_path": str(path),
                    "start_offset": start_offset,
                    "length": len(data),
                    "width": width,
                    "hex_dump": _hex_dump_lines(data, start_offset, width),
                }
            )
        except Exception as exc:
            return err(f"file_hex_dump failed: {exc}")

    @mcp.tool()
    def file_xor_probe(
        file_path: str,
        sample_bytes: int = 4096,
        max_key_length: int = 4,
        max_results: int = 10,
    ) -> Dict[str, object]:
        """Probe a file for likely short repeating XOR keys.

        This heuristic is aimed at misc/CTF samples where XOR-decoded output is
        expected to become mostly readable text.
        """
        try:
            validate_count(sample_bytes, 16, 2_000_000)
            validate_count(max_key_length, 1, 16)
            validate_count(max_results, 1, 100)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                sample = handle.read(sample_bytes)
            candidates = _derive_repeating_xor_key_candidates(sample, max_key_length, max_results)
            return ok(
                {
                    "file_path": str(path),
                    "sample_bytes": len(sample),
                    "max_key_length": max_key_length,
                    "count": len(candidates),
                    "note": "This heuristic works best when the XOR-decoded plaintext is mostly readable text.",
                    "candidates": candidates,
                }
            )
        except Exception as exc:
            return err(f"file_xor_probe failed: {exc}")

    @mcp.tool()
    def file_xor_apply(
        file_path: str,
        output_path: str,
        key_text: str = "",
        key_hex: str = "",
    ) -> Dict[str, object]:
        """Apply a repeating XOR key to a file and write the transformed bytes."""
        try:
            path = ensure_file(file_path)
            if bool(key_text) == bool(key_hex):
                return err("provide exactly one of key_text or key_hex")
            key = key_text.encode("utf-8") if key_text else bytes.fromhex(key_hex)
            if not key:
                return err("key cannot be empty")
            output = Path(output_path).expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes()
            decoded = _xor_bytes(data, key)
            output.write_bytes(decoded)
            return ok(
                {
                    "input_path": str(path),
                    "output_path": str(output),
                    "key_length": len(key),
                    "key_hex": key.hex(),
                    "size": len(decoded),
                }
            )
        except Exception as exc:
            return err(f"file_xor_apply failed: {exc}")

    @mcp.tool()
    def file_carve_embedded(
        file_path: str,
        output_dir: str = "",
        include_offset_zero: bool = False,
        scan_limit_bytes: int = 20_000_000,
        max_hits: int = 50,
        min_segment_size: int = 32,
    ) -> Dict[str, object]:
        """Carve embedded payloads into separate files based on signature offsets.

        Use this when signature_scan finds multiple strong magic headers or when a
        file looks concatenated, wrapped, or padded with hidden content.
        """
        try:
            validate_count(scan_limit_bytes, 64, 200_000_000)
            validate_count(max_hits, 1, 1000)
            validate_count(min_segment_size, 1, 10_000_000)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                data = handle.read(scan_limit_bytes)

            hits = _scan_magic_signatures(data, max_hits)
            hits = [hit for hit in hits if str(hit["name"]) in CARVE_SIGNATURE_NAMES]
            hits = [hit for hit in hits if include_offset_zero or int(hit["offset"]) > 0]
            hits.sort(key=lambda item: int(item["offset"]))

            if not hits:
                return ok(
                    {
                        "file_path": str(path),
                        "scan_limit_bytes": scan_limit_bytes,
                        "count": 0,
                        "segments": [],
                    }
                )

            destination_root = Path(output_dir).expanduser().resolve() if output_dir else path.parent / f"{path.stem}_carved"
            destination_root.mkdir(parents=True, exist_ok=True)

            segments: List[Dict[str, object]] = []
            for index, hit in enumerate(hits):
                start = int(hit["offset"])
                end = len(data) if index + 1 >= len(hits) else int(hits[index + 1]["offset"])
                size = end - start
                if size < min_segment_size:
                    continue
                suffix = _signature_suffix(str(hit["name"]))
                output = destination_root / f"{index:03d}_{hit['name']}_{start:08x}{suffix}"
                output.write_bytes(data[start:end])
                segments.append(
                    {
                        "index": index,
                        "name": hit["name"],
                        "description": hit["description"],
                        "start": start,
                        "end": end,
                        "size": size,
                        "output_path": str(output),
                    }
                )

            return ok(
                {
                    "file_path": str(path),
                    "output_dir": str(destination_root),
                    "scan_limit_bytes": scan_limit_bytes,
                    "signature_hits": hits,
                    "count": len(segments),
                    "segments": segments,
                }
            )
        except Exception as exc:
            return err(f"file_carve_embedded failed: {exc}")

    @mcp.tool()
    def text_guess_encoding(
        file_path: str,
        sample_bytes: int = 65536,
        max_candidates: int = 8,
    ) -> Dict[str, object]:
        """Guess likely text encodings for a file and show ranked previews.

        This is helpful when a file is readable text but renders as mojibake or
        when you need to distinguish UTF-8, GBK/GB18030, Shift-JIS, and similar
        encodings before further parsing.
        """
        try:
            validate_count(sample_bytes, 16, 8_000_000)
            validate_count(max_candidates, 1, 50)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                data = handle.read(sample_bytes)
            candidates = _guess_encoding_candidates(data, max_candidates)
            best = candidates[0] if candidates else None
            return ok(
                {
                    "file_path": str(path),
                    "sample_bytes": len(data),
                    "best_candidate": best,
                    "candidates": candidates,
                }
            )
        except Exception as exc:
            return err(f"text_guess_encoding failed: {exc}")

    @mcp.tool()
    def text_transcode_file(
        file_path: str,
        output_path: str,
        from_encoding: str = "auto",
        to_encoding: str = "utf-8",
        errors: Literal["strict", "ignore", "replace"] = "strict",
        add_bom: bool = False,
    ) -> Dict[str, object]:
        """Transcode a text file from one encoding to another.

        This is the follow-up tool to text_guess_encoding when you want a clean
        UTF-8 copy for grepping, OCR post-processing, or manual review.
        """
        try:
            path = ensure_file(file_path)
            output = Path(output_path).expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes()
            used_encoding = from_encoding
            if from_encoding == "auto":
                candidates = _guess_encoding_candidates(data[: min(len(data), 65536)], 8)
                if not candidates:
                    return err("failed to guess source encoding")
                used_encoding = str(candidates[0]["encoding"])
            text = data.decode(used_encoding, errors=errors)
            encoded = text.encode(to_encoding, errors=errors)
            if add_bom:
                if to_encoding.lower() in {"utf-8", "utf-8-sig"}:
                    encoded = b"\xef\xbb\xbf" + encoded.lstrip(b"\xef\xbb\xbf")
                elif to_encoding.lower() == "utf-16-le":
                    encoded = b"\xff\xfe" + encoded.lstrip(b"\xff\xfe")
                elif to_encoding.lower() == "utf-16-be":
                    encoded = b"\xfe\xff" + encoded.lstrip(b"\xfe\xff")
            output.write_bytes(encoded)
            return ok(
                {
                    "input_path": str(path),
                    "output_path": str(output),
                    "from_encoding": used_encoding,
                    "to_encoding": to_encoding,
                    "errors": errors,
                    "size": len(encoded),
                    "add_bom": add_bom,
                }
            )
        except Exception as exc:
            return err(f"text_transcode_file failed: {exc}")

    @mcp.tool()
    def text_diff(
        old_text: str,
        new_text: str,
        fromfile: str = "old",
        tofile: str = "new",
        context: bool = False,
        n: int = 3,
    ) -> Dict[str, object]:
        """Generate a text diff between two strings."""
        try:
            old_lines = old_text.splitlines(keepends=True)
            new_lines = new_text.splitlines(keepends=True)
            if context:
                diff_iter = difflib.context_diff(old_lines, new_lines, fromfile=fromfile, tofile=tofile, n=n)
            else:
                diff_iter = difflib.unified_diff(old_lines, new_lines, fromfile=fromfile, tofile=tofile, n=n)
            return ok({"diff": "".join(diff_iter)})
        except Exception as exc:
            return err(f"text_diff failed: {exc}")

    @mcp.tool()
    def file_diff(
        old_file: str,
        new_file: str,
        encoding: str = "utf-8",
        context: bool = False,
        n: int = 3,
    ) -> Dict[str, object]:
        """Generate a text diff between two files."""
        try:
            old_path = ensure_file(old_file)
            new_path = ensure_file(new_file)
            old_text = old_path.read_text(encoding=encoding)
            new_text = new_path.read_text(encoding=encoding)
            old_lines = old_text.splitlines(keepends=True)
            new_lines = new_text.splitlines(keepends=True)
            if context:
                diff_iter = difflib.context_diff(old_lines, new_lines, fromfile=str(old_path), tofile=str(new_path), n=n)
            else:
                diff_iter = difflib.unified_diff(old_lines, new_lines, fromfile=str(old_path), tofile=str(new_path), n=n)
            return ok({"diff": "".join(diff_iter)})
        except Exception as exc:
            return err(f"file_diff failed: {exc}")

    @mcp.tool()
    def file_info(file_path: str) -> Dict[str, object]:
        """Read lightweight file metadata and a small header preview.

        Use this for a fast first glance before running deeper tools like
        file_analyze or file_signature_scan.
        """
        try:
            path = ensure_file(file_path)
            stat = path.stat()
            mime_type, encoding = mimetypes.guess_type(str(path))
            with path.open("rb") as handle:
                head = handle.read(64)
            ratios = _byte_ratios(head)
            signature_hits = _scan_magic_signatures(head, 10)
            archive_hint = _archive_hint(path)
            extension_warning = _analyze_extension_mismatch(path, signature_hits)
            return ok(
                {
                    "file_path": str(path),
                    "name": path.name,
                    "suffix": path.suffix,
                    "size": stat.st_size,
                    "size_human": _human_size(stat.st_size),
                    "mime_type": mime_type,
                    "encoding_hint": encoding,
                    "head_hex": head.hex(),
                    "head_ascii": _preview_bytes(head),
                    "head_dump": _hex_dump_lines(head, 0, 16),
                    "primary_signature": next((item for item in signature_hits if int(item["offset"]) == 0), None),
                    "signature_hits": signature_hits,
                    "extension_warning": extension_warning,
                    "archive_hint": archive_hint,
                    "likely_text": ratios["printable_ratio"] >= 0.9 and ratios["null_ratio"] < 0.02,
                    "created_at": datetime.fromtimestamp(stat.st_ctime).astimezone().isoformat(),
                    "modified_at": datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(),
                    "accessed_at": datetime.fromtimestamp(stat.st_atime).astimezone().isoformat(),
                }
            )
        except Exception as exc:
            return err(f"file_info failed: {exc}")

    @mcp.tool()
    def read_text_file(
        file_path: str,
        encoding: str = "utf-8",
        start_line: int = 1,
        line_count: int = 200,
        max_chars: int = 20000,
    ) -> Dict[str, object]:
        """Read a slice of a text file."""
        try:
            path = ensure_file(file_path)
            if start_line < 1:
                return err("start_line must be >= 1")
            validate_count(line_count, 1, 10000)
            validate_count(max_chars, 1, 1_000_000)

            lines = path.read_text(encoding=encoding).splitlines()
            start_index = start_line - 1
            selected = lines[start_index : start_index + line_count]
            text = "\n".join(selected)
            truncated = len(text) > max_chars
            if truncated:
                text = text[:max_chars]

            return ok(
                {
                    "file_path": str(path),
                    "encoding": encoding,
                    "start_line": start_line,
                    "returned_lines": len(selected),
                    "truncated": truncated,
                    "text": text,
                }
            )
        except Exception as exc:
            return err(f"read_text_file failed: {exc}")

    @mcp.tool()
    def list_directory(
        directory_path: str = ".",
        recursive: bool = False,
        include_hidden: bool = False,
        only_files: bool = False,
        only_dirs: bool = False,
        pattern: str = "*",
        max_results: int = 200,
    ) -> Dict[str, object]:
        """List files and folders in a directory."""
        try:
            if only_files and only_dirs:
                return err("only_files and only_dirs cannot both be true")
            validate_count(max_results, 1, 5000)

            root = Path(directory_path).expanduser().resolve()
            if not root.exists():
                return err(f"directory not found: {root}")
            if not root.is_dir():
                return err(f"path is not a directory: {root}")

            iterator = root.rglob("*") if recursive else root.iterdir()
            entries = []
            for path in iterator:
                if not include_hidden and path.name.startswith("."):
                    continue
                if pattern != "*" and not fnmatch.fnmatch(path.name, pattern):
                    continue
                if only_files and not path.is_file():
                    continue
                if only_dirs and not path.is_dir():
                    continue

                info = {
                    "path": str(path),
                    "name": path.name,
                    "type": "file" if path.is_file() else "directory",
                }
                if path.is_file():
                    info["size"] = path.stat().st_size
                entries.append(info)
                if len(entries) >= max_results:
                    break

            return ok({"directory_path": str(root), "count": len(entries), "entries": entries})
        except Exception as exc:
            return err(f"list_directory failed: {exc}")

    @mcp.tool()
    def search_in_file(
        file_path: str,
        pattern: str,
        regex: bool = False,
        ignore_case: bool = False,
        max_matches: int = 50,
        encoding: str = "utf-8",
        mode: Literal["auto", "text", "binary"] = "auto",
        context_lines: int = 0,
        context_bytes: int = 32,
    ) -> Dict[str, object]:
        """Search inside text files, with optional binary fallback for agent-friendly usage."""
        try:
            validate_count(max_matches, 1, 1000)
            if context_lines < 0:
                return err("context_lines must be >= 0")
            if context_bytes < 0:
                return err("context_bytes must be >= 0")

            path = ensure_file(file_path)
            text_mode = mode

            if mode in {"auto", "text"}:
                try:
                    text = path.read_text(encoding=encoding)
                    lines = text.splitlines()
                    matches = []

                    if regex:
                        flags = re.IGNORECASE if ignore_case else 0
                        compiled = re.compile(pattern, flags)
                        for index, line in enumerate(lines):
                            if compiled.search(line):
                                matches.append(_build_line_match(lines, index, context_lines))
                            if len(matches) >= max_matches:
                                break
                    else:
                        needle = pattern.lower() if ignore_case else pattern
                        for index, line in enumerate(lines):
                            haystack = line.lower() if ignore_case else line
                            if needle in haystack:
                                matches.append(_build_line_match(lines, index, context_lines))
                            if len(matches) >= max_matches:
                                break

                    return ok(
                        {
                            "file_path": str(path),
                            "mode": "text",
                            "count": len(matches),
                            "matches": matches,
                        }
                    )
                except UnicodeDecodeError:
                    if mode == "text":
                        raise
                    text_mode = "binary"

            if regex:
                return err("regex is only supported in text mode")

            data = path.read_bytes()
            binary_matches = _search_binary_matches(
                data=data,
                needle=pattern.encode(encoding, errors="ignore"),
                ignore_case=ignore_case,
                max_matches=max_matches,
                context_bytes=context_bytes,
            )
            return ok(
                {
                    "file_path": str(path),
                    "mode": text_mode,
                    "count": len(binary_matches),
                    "matches": binary_matches,
                }
            )
        except Exception as exc:
            return err(f"search_in_file failed: {exc}")

    @mcp.tool()
    def extract_strings(
        file_path: str,
        min_length: int = 4,
        include_unicode: bool = True,
        unique: bool = False,
        max_results: int = 2000,
    ) -> Dict[str, object]:
        """Extract printable strings from text or binary files for misc and forensics workflows."""
        try:
            validate_count(min_length, 1, 4096)
            validate_count(max_results, 1, 50000)
            path = ensure_file(file_path)
            data = path.read_bytes()
            items, truncated = _extract_strings_entries(
                data=data,
                min_length=min_length,
                include_unicode=include_unicode,
                unique=unique,
                max_results=max_results,
            )
            return ok(
                {
                    "file_path": str(path),
                    "file_size": len(data),
                    "backend": "python",
                    "external_strings_command": EXTERNAL_STRINGS_COMMAND,
                    "min_length": min_length,
                    "include_unicode": include_unicode,
                    "unique": unique,
                    "count": len(items),
                    "truncated": truncated,
                    "strings": items,
                }
            )
        except Exception as exc:
            return err(f"extract_strings failed: {exc}")

    @mcp.tool()
    def search_strings_in_file(
        file_path: str,
        search_text: str,
        min_length: int = 4,
        case_sensitive: bool = True,
        include_unicode: bool = True,
        context_entries: int = 2,
        max_matches: int = 50,
        max_strings: int = 10000,
    ) -> Dict[str, object]:
        """Search extracted printable strings inside any file, including binaries."""
        try:
            validate_count(min_length, 1, 4096)
            validate_count(max_matches, 1, 1000)
            validate_count(max_strings, 1, 50000)
            if context_entries < 0:
                return err("context_entries must be >= 0")

            path = ensure_file(file_path)
            data = path.read_bytes()
            strings, truncated = _extract_strings_entries(
                data=data,
                min_length=min_length,
                include_unicode=include_unicode,
                unique=False,
                max_results=max_strings,
            )

            needle = search_text if case_sensitive else search_text.lower()
            matches: List[Dict[str, object]] = []

            for index, item in enumerate(strings):
                haystack = str(item["text"]) if case_sensitive else str(item["text"]).lower()
                if needle in haystack:
                    matches.append(
                        {
                            "offset": item["offset"],
                            "encoding": item["encoding"],
                            "text": item["text"],
                            "context_before": [
                                entry["text"] for entry in strings[max(0, index - context_entries) : index]
                            ],
                            "context_after": [
                                entry["text"]
                                for entry in strings[index + 1 : index + 1 + context_entries]
                            ],
                        }
                    )
                if len(matches) >= max_matches:
                    break

            return ok(
                {
                    "file_path": str(path),
                    "search_text": search_text,
                    "case_sensitive": case_sensitive,
                    "min_length": min_length,
                    "include_unicode": include_unicode,
                    "count": len(matches),
                    "truncated_strings": truncated,
                    "matches": matches,
                }
            )
        except Exception as exc:
            return err(f"search_strings_in_file failed: {exc}")
