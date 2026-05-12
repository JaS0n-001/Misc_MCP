from __future__ import annotations

import binascii
import fnmatch
import itertools
import os
import shutil
import struct
import subprocess
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count

try:
    import py7zr

    HAS_PY7ZR = True
except Exception:
    py7zr = None  # type: ignore[assignment]
    HAS_PY7ZR = False

try:
    import rarfile

    HAS_RARFILE = True
except Exception:
    rarfile = None  # type: ignore[assignment]
    HAS_RARFILE = False


ZIP_LIKE_SUFFIXES = {
    ".zip",
    ".jar",
    ".apk",
    ".docx",
    ".xlsx",
    ".pptx",
    ".odt",
    ".ods",
    ".odp",
    ".epub",
}
TAR_LIKE_SUFFIXES = {
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
}


def _discover_existing_path(candidates: Iterable[str]) -> Optional[Path]:
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.exists():
            return path.resolve()
    return None


SEVEN_ZIP_EXE = _discover_existing_path(
    [
        os.getenv("MISC_MCP_7Z_EXE", ""),
        r"E:\ctftool\7-zip\7z.exe",
        r"E:\ctftool\autopsy\7-Zip\7z.exe",
        shutil.which("7z") or "",
    ]
)
BKCRACK_EXE = _discover_existing_path(
    [
        os.getenv("MISC_MCP_BKCRACK_EXE", ""),
        r"E:\ctftool\bkcrack-1.8.1-win64\bkcrack.exe",
    ]
)


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "seven_zip_exe": SEVEN_ZIP_EXE is not None,
        "py7zr": HAS_PY7ZR,
        "rarfile": HAS_RARFILE,
        "bkcrack_exe": BKCRACK_EXE is not None,
    }


def get_feature_flags() -> Dict[str, bool]:
    seven_zip_enabled = HAS_PY7ZR or SEVEN_ZIP_EXE is not None
    return {
        "archive_info": True,
        "archive_list": True,
        "archive_extract": True,
        "archive_batch_extract": True,
        "archive_test": True,
        "archive_create_zip": True,
        "zip_scan_headers": True,
        "zip_recover_entries": True,
        "zip_password_probe": True,
        "archive_7z_support": seven_zip_enabled,
        "archive_rar_support": HAS_RARFILE or SEVEN_ZIP_EXE is not None,
        "zip_bkcrack_attack": BKCRACK_EXE is not None,
        "zip_bkcrack_unlock": BKCRACK_EXE is not None,
        "zip_bkcrack_recover_password": BKCRACK_EXE is not None,
        "zip_password_bruteforce": SEVEN_ZIP_EXE is not None,
        "zip_crc32_bruteforce": True,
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


def _archive_suffix(path: Path) -> str:
    suffixes = [suffix.lower() for suffix in path.suffixes]
    if len(suffixes) >= 2:
        joined = "".join(suffixes[-2:])
        if joined in TAR_LIKE_SUFFIXES:
            return joined
    return path.suffix.lower()


def _detect_archive_type(path: Path) -> str:
    suffix = _archive_suffix(path)
    if suffix in TAR_LIKE_SUFFIXES:
        return "tar"
    if suffix == ".7z":
        return "7z"
    if suffix == ".rar":
        return "rar"
    if suffix in ZIP_LIKE_SUFFIXES:
        return "zip"
    try:
        if zipfile.is_zipfile(path):
            return "zip"
    except Exception:
        pass
    try:
        if tarfile.is_tarfile(path):
            return "tar"
    except Exception:
        pass
    if HAS_PY7ZR:
        try:
            if py7zr.is_7zfile(path):
                return "7z"
        except Exception:
            pass
    return "unknown"


def _default_output_dir(path: Path, suffix: str) -> Path:
    name = path.name
    for token in (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz2", ".txz", ".zip", ".7z", ".rar"):
        if name.lower().endswith(token):
            name = name[: -len(token)]
            break
    if not name:
        name = path.stem or "archive"
    return path.parent / f"{name}_{suffix}"


def _relative_archive_path(name: str) -> Path:
    normalized = name.replace("\\", "/")
    drive, normalized = os.path.splitdrive(normalized)
    normalized = normalized.lstrip("/")
    if drive:
        raise ValueError(f"archive entry uses an absolute drive path: {name}")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValueError(f"archive entry escapes output directory: {name}")
    if not parts:
        raise ValueError(f"archive entry path is empty or invalid: {name}")
    return Path(*parts)


def _resolve_output_path(output_root: Path, member_name: str) -> Path:
    destination = (output_root / _relative_archive_path(member_name)).resolve()
    output_root = output_root.resolve()
    if destination != output_root and output_root not in destination.parents:
        raise ValueError(f"archive entry escapes output directory: {member_name}")
    return destination


def _safe_write_member_bytes(output_root: Path, member_name: str, data: bytes, overwrite: bool) -> Path:
    destination = _resolve_output_path(output_root, member_name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and not overwrite:
        raise FileExistsError(f"destination already exists: {destination}")
    destination.write_bytes(data)
    return destination


def _zip_compression_name(method: int) -> str:
    mapping = {
        zipfile.ZIP_STORED: "stored",
        zipfile.ZIP_DEFLATED: "deflated",
        getattr(zipfile, "ZIP_BZIP2", -1): "bzip2",
        getattr(zipfile, "ZIP_LZMA", -1): "lzma",
    }
    return mapping.get(method, f"method_{method}")


def _charset_pattern(name: str) -> str:
    mapping = {
        "digits": "0123456789",
        "lower": "abcdefghijklmnopqrstuvwxyz",
        "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "alpha": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "alnum": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "hex": "0123456789abcdef",
        "hex_upper": "0123456789ABCDEF",
        "printable": "".join(chr(code) for code in range(32, 127)),
    }
    if name in mapping:
        return mapping[name]
    return name


def _parse_7z_listing(text: str) -> Dict[str, Any]:
    archive_props: Dict[str, str] = {}
    entries: List[Dict[str, str]] = []
    section = "preamble"
    current: Dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        if line.startswith("Listing archive:"):
            archive_props["archive_path"] = line.split(":", 1)[1].strip()
            continue
        if line == "--":
            section = "archive"
            continue
        if line.startswith("----------"):
            if section == "entries" and current:
                entries.append(current)
                current = {}
            section = "entries"
            continue
        if "=" not in line:
            continue
        key, value = [item.strip() for item in line.split("=", 1)]
        if section == "archive":
            archive_props[key] = value
            continue
        if section == "entries":
            if key == "Path" and current:
                entries.append(current)
                current = {}
            current[key] = value
    if current:
        entries.append(current)
    parsed_entries: List[Dict[str, Any]] = []
    for entry in entries:
        size = entry.get("Size")
        packed_size = entry.get("Packed Size")
        parsed_entries.append(
            {
                "name": entry.get("Path", ""),
                "is_dir": entry.get("Folder", "-") == "+",
                "size": int(size) if size and size.isdigit() else None,
                "compressed_size": int(packed_size) if packed_size and packed_size.isdigit() else None,
                "modified_at": entry.get("Modified"),
                "encrypted": entry.get("Encrypted", "-") not in {"-", "", "0", "False", "false"},
                "method": entry.get("Method"),
                "crc": entry.get("CRC"),
                "attributes": entry.get("Attributes"),
                "raw": entry,
            }
        )
    return {"archive_properties": archive_props, "entries": parsed_entries}


def _run_7z_list(path: Path, password: str, timeout_seconds: int) -> Dict[str, Any]:
    if SEVEN_ZIP_EXE is None:
        raise FileNotFoundError("7z executable is unavailable")
    command = [str(SEVEN_ZIP_EXE), "l", "-slt"]
    if password:
        command.append(f"-p{password}")
    command.append(str(path))
    completed = _run_command(command, timeout_seconds)
    parsed = _parse_7z_listing(completed.stdout)
    return {
        "command": command,
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "archive_properties": parsed["archive_properties"],
        "entries": parsed["entries"],
    }


def _zip_name_bytes(name: str, flag_bits: int) -> List[bytes]:
    values: List[bytes] = []
    encodings = ["utf-8", "cp437"] if flag_bits & 0x800 else ["cp437", "utf-8"]
    for encoding in encodings:
        try:
            encoded = name.encode(encoding)
        except Exception:
            continue
        if encoded not in values:
            values.append(encoded)
    return values


def _find_all_offsets(blob: bytes, needle: bytes, max_results: int = 256) -> List[int]:
    offsets: List[int] = []
    start = 0
    while len(offsets) < max_results:
        offset = blob.find(needle, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + 1
    return offsets


def _parse_local_header(blob: bytes, offset: int) -> Dict[str, int]:
    if offset < 0 or offset + 30 > len(blob):
        raise ValueError(f"local header is truncated at offset {offset}")
    values = struct.unpack("<IHHHHHIIIHH", blob[offset : offset + 30])
    if values[0] != 0x04034B50:
        raise ValueError(f"local header signature not found at offset {offset}")
    _, version_needed, flag_bits, compression_method, mod_time, mod_date, crc32, compressed_size, file_size, filename_length, extra_length = values
    return {
        "version_needed": version_needed,
        "flag_bits": flag_bits,
        "compression_method": compression_method,
        "mod_time": mod_time,
        "mod_date": mod_date,
        "crc32": crc32,
        "compressed_size": compressed_size,
        "file_size": file_size,
        "filename_length": filename_length,
        "extra_length": extra_length,
        "name_start": offset + 30,
        "data_offset": offset + 30 + filename_length + extra_length,
    }


def _scan_zip_headers(path: Path, max_entries: int) -> Dict[str, Any]:
    blob = path.read_bytes()
    local_offsets = _find_all_offsets(blob, b"PK\x03\x04")
    central_offsets = _find_all_offsets(blob, b"PK\x01\x02")
    eocd_offsets = _find_all_offsets(blob, b"PK\x05\x06")
    report: Dict[str, Any] = {
        "file_path": str(path),
        "file_size": len(blob),
        "signature_offsets": {
            "local_headers": local_offsets[:max_entries],
            "central_headers": central_offsets[:max_entries],
            "eocd": eocd_offsets[:max_entries],
        },
        "entry_count": 0,
        "entries": [],
        "anomalies": [],
    }

    if eocd_offsets:
        eocd_offset = eocd_offsets[-1]
        eocd_end = eocd_offset + 22
        if eocd_end < len(blob):
            report["anomalies"].append(
                {
                    "type": "trailing_data_after_eocd",
                    "bytes_after_eocd": len(blob) - eocd_end,
                    "eocd_offset": eocd_offset,
                }
            )

    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
    except Exception as exc:
        report["anomalies"].append({"type": "central_directory_parse_failed", "error": str(exc)})
        return report

    report["entry_count"] = len(infos)
    for info in infos[:max_entries]:
        anomalies: List[str] = []
        local_name = None
        try:
            header = _parse_local_header(blob, info.header_offset)
            local_name_bytes = blob[header["name_start"] : header["name_start"] + header["filename_length"]]
            local_name = local_name_bytes.decode("utf-8" if info.flag_bits & 0x800 else "cp437", errors="replace")
            if header["filename_length"] == 0:
                anomalies.append("local_filename_missing")
            if local_name and local_name != info.filename:
                anomalies.append("local_filename_mismatch")
            if header["flag_bits"] != info.flag_bits:
                anomalies.append("flag_bits_mismatch")
            if header["compression_method"] != info.compress_type:
                anomalies.append("compression_method_mismatch")
            start = header["data_offset"]
            for name_bytes in _zip_name_bytes(info.filename, info.flag_bits):
                if blob[start : start + len(name_bytes)] == name_bytes:
                    anomalies.append("central_filename_embedded_in_data")
                    break
            local_header: Dict[str, Any] = header
        except Exception as exc:
            local_header = {"error": str(exc)}
            anomalies.append("local_header_parse_failed")

        report["entries"].append(
            {
                "name": info.filename,
                "header_offset": info.header_offset,
                "compressed_size": info.compress_size,
                "file_size": info.file_size,
                "compression_method": _zip_compression_name(info.compress_type),
                "compression_method_id": info.compress_type,
                "flag_bits": info.flag_bits,
                "encrypted": bool(info.flag_bits & 0x1),
                "crc32": f"{info.CRC:08x}",
                "local_filename": local_name,
                "local_header": local_header,
                "anomalies": anomalies,
            }
        )

    return report


def _recover_zip_entry(blob: bytes, info: zipfile.ZipInfo) -> Dict[str, Any]:
    header = _parse_local_header(blob, info.header_offset)
    if header["flag_bits"] & 0x1:
        raise ValueError("entry appears encrypted in the local header")

    compression_method = header["compression_method"]
    compressed_size = header["compressed_size"] or info.compress_size
    data_offset = header["data_offset"]
    candidates: List[tuple[int, str, int]] = [(data_offset, "local_data_offset", 0)]
    for name_bytes in _zip_name_bytes(info.filename, info.flag_bits):
        if blob[data_offset : data_offset + len(name_bytes)] == name_bytes:
            candidates.append((data_offset + len(name_bytes), "skip_embedded_filename_prefix", len(name_bytes)))

    seen_offsets: set[int] = set()
    errors: List[str] = []
    for candidate_offset, strategy, skipped_bytes in candidates:
        if candidate_offset in seen_offsets:
            continue
        seen_offsets.add(candidate_offset)
        compressed_end = candidate_offset + compressed_size
        if compressed_end > len(blob):
            errors.append(f"{strategy}: compressed data is truncated")
            continue
        compressed_data = blob[candidate_offset:compressed_end]

        try:
            if compression_method == zipfile.ZIP_STORED:
                recovered = compressed_data
            elif compression_method == zipfile.ZIP_DEFLATED:
                recovered = zlib.decompress(compressed_data, -15)
            else:
                raise ValueError(f"unsupported compression method {compression_method}")
        except Exception as exc:
            errors.append(f"{strategy}: decompression failed: {exc}")
            continue

        if info.file_size and len(recovered) != info.file_size:
            errors.append(f"{strategy}: size mismatch after recovery")
            continue
        crc32 = binascii.crc32(recovered) & 0xFFFFFFFF
        if crc32 != info.CRC:
            errors.append(f"{strategy}: CRC mismatch after recovery")
            continue

        return {
            "name": info.filename,
            "size": len(recovered),
            "compressed_size": compressed_size,
            "compression_method": _zip_compression_name(compression_method),
            "strategy": strategy,
            "used_data_offset": candidate_offset,
            "skipped_prefix_bytes": skipped_bytes,
            "data": recovered,
        }

    raise ValueError("; ".join(errors) if errors else "no recovery strategy succeeded")


def _parse_bkcrack_output(text: str) -> Dict[str, Any]:
    parsed: Dict[str, Any] = {"raw": text}
    keys = {}
    password = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Keys:"):
            parts = line.split()
            if len(parts) >= 4:
                keys = {"x": parts[-3], "y": parts[-2], "z": parts[-1]}
        if "password:" in line.lower():
            password = line.split(":", 1)[1].strip()
    if keys:
        parsed["keys"] = keys
    if password:
        parsed["password"] = password
    return parsed


def _extract_archive_path(
    path: Path,
    destination_root: Path,
    password: str,
    overwrite: bool,
    timeout_seconds: int,
) -> Dict[str, Any]:
    archive_type = _detect_archive_type(path)
    destination_root.mkdir(parents=True, exist_ok=True)

    if archive_type == "zip":
        extracted: List[str] = []
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                target = _resolve_output_path(destination_root, info.filename)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    extracted.append(str(target))
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() and not overwrite:
                    raise FileExistsError(f"destination already exists: {target}")
                with archive.open(info, pwd=password.encode("utf-8") if password else None) as source:
                    with target.open("wb") as handle:
                        shutil.copyfileobj(source, handle)
                extracted.append(str(target))
        return {
            "file_path": str(path),
            "archive_type": "zip",
            "handler": "zipfile",
            "output_dir": str(destination_root),
            "extracted_count": len(extracted),
            "extracted_paths": extracted,
        }

    if archive_type == "tar":
        extracted = []
        skipped: List[Dict[str, str]] = []
        with tarfile.open(path, mode="r:*") as archive:
            for member in archive.getmembers():
                target = _resolve_output_path(destination_root, member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    extracted.append(str(target))
                    continue
                if not member.isfile():
                    skipped.append({"name": member.name, "reason": "only regular files and directories are extracted"})
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() and not overwrite:
                    raise FileExistsError(f"destination already exists: {target}")
                source = archive.extractfile(member)
                if source is None:
                    skipped.append({"name": member.name, "reason": "unable to read member content"})
                    continue
                with source, target.open("wb") as handle:
                    shutil.copyfileobj(source, handle)
                extracted.append(str(target))
        return {
            "file_path": str(path),
            "archive_type": "tar",
            "handler": "tarfile",
            "output_dir": str(destination_root),
            "extracted_count": len(extracted),
            "extracted_paths": extracted,
            "skipped_entries": skipped,
        }

    if archive_type == "7z" and HAS_PY7ZR:
        listed = archive_list_internal(path, password, 5000, timeout_seconds)
        for entry in listed["entries"]:
            _relative_archive_path(str(entry["name"]))
        with py7zr.SevenZipFile(path, mode="r", password=password or None) as archive:
            archive.extractall(path=destination_root)
        return {
            "file_path": str(path),
            "archive_type": "7z",
            "handler": "py7zr",
            "output_dir": str(destination_root),
            "entry_count": len(listed["entries"]),
        }

    if archive_type == "rar" and HAS_RARFILE:
        listed = archive_list_internal(path, password, 5000, timeout_seconds)
        for entry in listed["entries"]:
            _relative_archive_path(str(entry["name"]))
        extracted_paths: List[str] = []
        with rarfile.RarFile(path) as archive:
            for info in archive.infolist():
                target = _resolve_output_path(destination_root, info.filename)
                if info.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    extracted_paths.append(str(target))
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() and not overwrite:
                    raise FileExistsError(f"destination already exists: {target}")
                with archive.open(info, pwd=password or None) as source:
                    with target.open("wb") as handle:
                        shutil.copyfileobj(source, handle)
                extracted_paths.append(str(target))
        return {
            "file_path": str(path),
            "archive_type": "rar",
            "handler": "rarfile",
            "output_dir": str(destination_root),
            "extracted_count": len(extracted_paths),
            "extracted_paths": extracted_paths,
        }

    if SEVEN_ZIP_EXE is not None:
        listed = archive_list_internal(path, password, 5000, timeout_seconds)
        for entry in listed["entries"]:
            _relative_archive_path(str(entry["name"]))
        command = [str(SEVEN_ZIP_EXE), "x", "-y", f"-o{destination_root}"]
        if password:
            command.append(f"-p{password}")
        command.append(str(path))
        completed = _run_command(command, timeout_seconds)
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr or completed.stdout or "7z extraction failed")
        return {
            "file_path": str(path),
            "archive_type": archive_type,
            "handler": "7z",
            "output_dir": str(destination_root),
            "entry_count": len(listed["entries"]),
            "command": command,
        }

    raise ValueError(f"archive_extract does not support `{archive_type}` archives in the current environment")


def archive_list_internal(path: Path, password: str, max_entries: int, timeout_seconds: int) -> Dict[str, Any]:
    archive_type = _detect_archive_type(path)

    if archive_type == "zip":
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
        entries = [
            {
                "name": info.filename,
                "is_dir": info.is_dir(),
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "compression_method": _zip_compression_name(info.compress_type),
                "compression_method_id": info.compress_type,
                "flag_bits": info.flag_bits,
                "encrypted": bool(info.flag_bits & 0x1),
                "header_offset": info.header_offset,
            }
            for info in infos[:max_entries]
        ]
        return {
            "file_path": str(path),
            "archive_type": "zip",
            "handler": "zipfile",
            "entry_count": len(infos),
            "truncated": len(infos) > max_entries,
            "entries": entries,
        }

    if archive_type == "tar":
        with tarfile.open(path, mode="r:*") as archive:
            members = archive.getmembers()
        entries = [
            {
                "name": member.name,
                "is_dir": member.isdir(),
                "size": member.size,
                "modified_at": member.mtime,
                "linkname": member.linkname or None,
            }
            for member in members[:max_entries]
        ]
        return {
            "file_path": str(path),
            "archive_type": "tar",
            "handler": "tarfile",
            "entry_count": len(members),
            "truncated": len(members) > max_entries,
            "entries": entries,
        }

    if archive_type == "7z" and HAS_PY7ZR:
        with py7zr.SevenZipFile(path, mode="r", password=password or None) as archive:
            infos = archive.list()
        entries = [
            {
                "name": info.filename,
                "is_dir": info.is_directory,
                "size": info.uncompressed,
                "compressed_size": info.compressed,
                "created_at": info.creationtime.isoformat() if info.creationtime else None,
                "crc32": f"{info.crc32:08x}" if getattr(info, "crc32", None) is not None else None,
            }
            for info in infos[:max_entries]
        ]
        return {
            "file_path": str(path),
            "archive_type": "7z",
            "handler": "py7zr",
            "entry_count": len(infos),
            "truncated": len(infos) > max_entries,
            "entries": entries,
        }

    if archive_type == "rar" and HAS_RARFILE:
        with rarfile.RarFile(path) as archive:
            infos = archive.infolist()
        entries = [
            {
                "name": info.filename,
                "is_dir": info.isdir(),
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "modified_at": info.date_time,
                "crc32": f"{info.CRC:08x}",
                "encrypted": info.needs_password(),
            }
            for info in infos[:max_entries]
        ]
        return {
            "file_path": str(path),
            "archive_type": "rar",
            "handler": "rarfile",
            "entry_count": len(infos),
            "truncated": len(infos) > max_entries,
            "entries": entries,
        }

    if SEVEN_ZIP_EXE is not None:
        listed = _run_7z_list(path, password, timeout_seconds)
        return {
            "file_path": str(path),
            "archive_type": listed["archive_properties"].get("Type", archive_type),
            "handler": "7z",
            "entry_count": len(listed["entries"]),
            "truncated": len(listed["entries"]) > max_entries,
            "seven_zip_exit_code": listed["exit_code"],
            "warnings_detected": listed["exit_code"] != 0,
            "entries": listed["entries"][:max_entries],
        }

    raise ValueError(f"archive_list does not support `{archive_type}` archives in the current environment")


def register_archive_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def archive_info(file_path: str, password: str = "", timeout_seconds: int = 120) -> Dict[str, Any]:
        """Inspect an archive and report its type, handler, entry count, and anomalies."""
        try:
            validate_count(timeout_seconds, 1, 3600)
            path = ensure_file(file_path)
            archive_type = _detect_archive_type(path)
            payload: Dict[str, Any] = {
                "file_path": str(path),
                "size": path.stat().st_size,
                "archive_type": archive_type,
            }

            if archive_type == "zip":
                with zipfile.ZipFile(path) as archive:
                    infos = archive.infolist()
                    comment = archive.comment
                payload.update(
                    {
                        "handler": "zipfile",
                        "entry_count": len(infos),
                        "encrypted_entries": sum(1 for info in infos if info.flag_bits & 0x1),
                        "comment_length": len(comment),
                        "zip_structure": _scan_zip_headers(path, 100),
                    }
                )
                return ok(payload)

            if archive_type == "tar":
                with tarfile.open(path, mode="r:*") as archive:
                    members = archive.getmembers()
                payload.update({"handler": "tarfile", "entry_count": len(members)})
                return ok(payload)

            if archive_type == "7z" and HAS_PY7ZR:
                with py7zr.SevenZipFile(path, mode="r", password=password or None) as archive:
                    entries = archive.list()
                payload.update({"handler": "py7zr", "entry_count": len(entries)})
                return ok(payload)

            if archive_type == "rar" and HAS_RARFILE:
                with rarfile.RarFile(path) as archive:
                    infos = archive.infolist()
                payload.update({"handler": "rarfile", "entry_count": len(infos)})
                return ok(payload)

            if SEVEN_ZIP_EXE is not None:
                listed = _run_7z_list(path, password, timeout_seconds)
                payload.update(
                    {
                        "handler": "7z",
                        "entry_count": len(listed["entries"]),
                        "seven_zip_exit_code": listed["exit_code"],
                        "seven_zip_archive_properties": listed["archive_properties"],
                        "warnings_detected": listed["exit_code"] != 0,
                    }
                )
                return ok(payload)

            return err(f"archive_info does not support `{archive_type}` archives in the current environment")
        except Exception as exc:
            return err(f"archive_info failed: {exc}")

    @mcp.tool()
    def archive_list(
        file_path: str,
        password: str = "",
        max_entries: int = 500,
        timeout_seconds: int = 120,
    ) -> Dict[str, Any]:
        """List entries inside an archive file."""
        try:
            validate_count(max_entries, 1, 5000)
            validate_count(timeout_seconds, 1, 3600)
            path = ensure_file(file_path)
            archive_type = _detect_archive_type(path)

            if archive_type == "zip":
                with zipfile.ZipFile(path) as archive:
                    infos = archive.infolist()
                entries = [
                    {
                        "name": info.filename,
                        "is_dir": info.is_dir(),
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                        "compression_method": _zip_compression_name(info.compress_type),
                        "compression_method_id": info.compress_type,
                        "flag_bits": info.flag_bits,
                        "encrypted": bool(info.flag_bits & 0x1),
                        "header_offset": info.header_offset,
                    }
                    for info in infos[:max_entries]
                ]
                return ok(
                    {
                        "file_path": str(path),
                        "archive_type": "zip",
                        "handler": "zipfile",
                        "entry_count": len(infos),
                        "truncated": len(infos) > max_entries,
                        "entries": entries,
                    }
                )

            if archive_type == "tar":
                with tarfile.open(path, mode="r:*") as archive:
                    members = archive.getmembers()
                entries = [
                    {
                        "name": member.name,
                        "is_dir": member.isdir(),
                        "size": member.size,
                        "modified_at": member.mtime,
                        "linkname": member.linkname or None,
                    }
                    for member in members[:max_entries]
                ]
                return ok(
                    {
                        "file_path": str(path),
                        "archive_type": "tar",
                        "handler": "tarfile",
                        "entry_count": len(members),
                        "truncated": len(members) > max_entries,
                        "entries": entries,
                    }
                )

            if archive_type == "7z" and HAS_PY7ZR:
                with py7zr.SevenZipFile(path, mode="r", password=password or None) as archive:
                    infos = archive.list()
                entries = [
                    {
                        "name": info.filename,
                        "is_dir": info.is_directory,
                        "size": info.uncompressed,
                        "compressed_size": info.compressed,
                        "created_at": info.creationtime.isoformat() if info.creationtime else None,
                        "crc32": f"{info.crc32:08x}" if getattr(info, "crc32", None) is not None else None,
                    }
                    for info in infos[:max_entries]
                ]
                return ok(
                    {
                        "file_path": str(path),
                        "archive_type": "7z",
                        "handler": "py7zr",
                        "entry_count": len(infos),
                        "truncated": len(infos) > max_entries,
                        "entries": entries,
                    }
                )

            if archive_type == "rar" and HAS_RARFILE:
                with rarfile.RarFile(path) as archive:
                    infos = archive.infolist()
                entries = [
                    {
                        "name": info.filename,
                        "is_dir": info.isdir(),
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                        "modified_at": info.date_time,
                        "crc32": f"{info.CRC:08x}",
                        "encrypted": info.needs_password(),
                    }
                    for info in infos[:max_entries]
                ]
                return ok(
                    {
                        "file_path": str(path),
                        "archive_type": "rar",
                        "handler": "rarfile",
                        "entry_count": len(infos),
                        "truncated": len(infos) > max_entries,
                        "entries": entries,
                    }
                )

            if SEVEN_ZIP_EXE is not None:
                listed = _run_7z_list(path, password, timeout_seconds)
                return ok(
                    {
                        "file_path": str(path),
                        "archive_type": listed["archive_properties"].get("Type", archive_type),
                        "handler": "7z",
                        "entry_count": len(listed["entries"]),
                        "truncated": len(listed["entries"]) > max_entries,
                        "seven_zip_exit_code": listed["exit_code"],
                        "warnings_detected": listed["exit_code"] != 0,
                        "entries": listed["entries"][:max_entries],
                    }
                )

            return err(f"archive_list does not support `{archive_type}` archives in the current environment")
        except Exception as exc:
            return err(f"archive_list failed: {exc}")

    @mcp.tool()
    def archive_extract(
        file_path: str,
        output_dir: str = "",
        password: str = "",
        overwrite: bool = False,
        timeout_seconds: int = 300,
    ) -> Dict[str, Any]:
        """Extract an archive into a directory."""
        try:
            validate_count(timeout_seconds, 1, 7200)
            path = ensure_file(file_path)
            destination_root = Path(output_dir).expanduser().resolve() if output_dir else _default_output_dir(path, "extracted")
            return ok(_extract_archive_path(path, destination_root, password, overwrite, timeout_seconds))
        except Exception as exc:
            return err(f"archive_extract failed: {exc}")

    @mcp.tool()
    def archive_batch_extract(
        input_path: str,
        output_root: str = "",
        password: str = "",
        recursive: bool = True,
        max_depth: int = 3,
        max_archives: int = 100,
        overwrite: bool = False,
        timeout_seconds: int = 300,
    ) -> Dict[str, Any]:
        """Extract one or more archives and recursively process nested archives."""
        try:
            validate_count(max_archives, 1, 1000)
            validate_count(timeout_seconds, 1, 7200)
            if not (0 <= max_depth <= 20):
                return err("max_depth must be between 0 and 20")

            source = Path(input_path).expanduser().resolve()
            if not source.exists():
                return err(f"input path not found: {source}")

            root = Path(output_root).expanduser().resolve() if output_root else (
                source.parent / f"{source.stem}_batch_extracted" if source.is_file() else source / "_batch_extracted"
            )
            root.mkdir(parents=True, exist_ok=True)

            queue: List[tuple[Path, int]] = []
            seen: set[str] = set()
            limit_reached = False

            def enqueue(path: Path, depth: int) -> None:
                nonlocal limit_reached
                resolved = str(path.resolve())
                if resolved in seen:
                    return
                if _detect_archive_type(path) == "unknown":
                    return
                if len(seen) >= max_archives:
                    limit_reached = True
                    return
                seen.add(resolved)
                queue.append((path.resolve(), depth))

            if source.is_file():
                enqueue(source, 0)
            else:
                iterator = source.rglob("*") if recursive else source.iterdir()
                for child in iterator:
                    if child.is_file():
                        enqueue(child, 0)

            processed: List[Dict[str, Any]] = []
            failures: List[Dict[str, Any]] = []

            while queue:
                archive_path, depth = queue.pop(0)
                destination = root / f"{len(processed):03d}_d{depth}_{archive_path.name}_extracted"
                try:
                    payload = _extract_archive_path(archive_path, destination, password, overwrite, timeout_seconds)
                    payload["depth"] = depth
                    processed.append(payload)
                    if recursive and depth < max_depth:
                        for child in destination.rglob("*"):
                            if child.is_file():
                                enqueue(child, depth + 1)
                except Exception as exc:
                    failures.append({"file_path": str(archive_path), "depth": depth, "error": str(exc)})

            return ok(
                {
                    "input_path": str(source),
                    "output_root": str(root),
                    "recursive": recursive,
                    "max_depth": max_depth,
                    "max_archives": max_archives,
                    "processed_count": len(processed),
                    "failure_count": len(failures),
                    "limit_reached": limit_reached,
                    "processed_archives": processed,
                    "failed_archives": failures,
                }
            )
        except Exception as exc:
            return err(f"archive_batch_extract failed: {exc}")

    @mcp.tool()
    def archive_create_zip(
        input_paths: List[str],
        output_path: str,
        overwrite: bool = False,
        compression: Literal["stored", "deflated"] = "deflated",
    ) -> Dict[str, Any]:
        """Create a ZIP archive from files or directories."""
        try:
            if not input_paths:
                return err("input_paths cannot be empty")
            destination = Path(output_path).expanduser().resolve()
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists() and not overwrite:
                return err(f"output already exists: {destination}")
            compression_method = zipfile.ZIP_STORED if compression == "stored" else zipfile.ZIP_DEFLATED
            added: List[Dict[str, Any]] = []
            with zipfile.ZipFile(destination, mode="w", compression=compression_method) as archive:
                for raw_input in input_paths:
                    source = Path(raw_input).expanduser().resolve()
                    if not source.exists():
                        return err(f"input path does not exist: {source}")
                    if source.is_file():
                        archive.write(source, arcname=source.name)
                        added.append({"source": str(source), "arcname": source.name, "type": "file"})
                        continue
                    for child in source.rglob("*"):
                        if child.is_dir():
                            continue
                        arcname = str(child.relative_to(source.parent)).replace("\\", "/")
                        archive.write(child, arcname=arcname)
                        added.append({"source": str(child), "arcname": arcname, "type": "file"})
            return ok({"output_path": str(destination), "compression": compression, "added_count": len(added), "entries": added})
        except Exception as exc:
            return err(f"archive_create_zip failed: {exc}")

    @mcp.tool()
    def archive_test(file_path: str, password: str = "", timeout_seconds: int = 300) -> Dict[str, Any]:
        """Test archive integrity and report whether it appears readable."""
        try:
            validate_count(timeout_seconds, 1, 7200)
            path = ensure_file(file_path)
            archive_type = _detect_archive_type(path)
            if archive_type == "zip":
                tested = 0
                with zipfile.ZipFile(path) as archive:
                    for info in archive.infolist():
                        if info.is_dir():
                            continue
                        with archive.open(info, pwd=password.encode("utf-8") if password else None) as source:
                            while source.read(1024 * 1024):
                                pass
                        tested += 1
                return ok({"file_path": str(path), "archive_type": "zip", "handler": "zipfile", "valid": True, "tested_entries": tested})

            if archive_type == "tar":
                with tarfile.open(path, mode="r:*") as archive:
                    member_count = len(archive.getmembers())
                return ok({"file_path": str(path), "archive_type": "tar", "handler": "tarfile", "valid": True, "tested_entries": member_count, "note": "tar integrity check verifies headers and member enumeration"})

            if SEVEN_ZIP_EXE is not None:
                command = [str(SEVEN_ZIP_EXE), "t"]
                if password:
                    command.append(f"-p{password}")
                command.append(str(path))
                completed = _run_command(command, timeout_seconds)
                return ok({"file_path": str(path), "archive_type": archive_type, "handler": "7z", "valid": completed.returncode == 0, "exit_code": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr, "command": command})

            return err(f"archive_test does not support `{archive_type}` archives in the current environment")
        except Exception as exc:
            return err(f"archive_test failed: {exc}")

    @mcp.tool()
    def zip_scan_headers(file_path: str, max_entries: int = 200) -> Dict[str, Any]:
        """Inspect ZIP local headers, central directory entries, and structural anomalies."""
        try:
            path = ensure_file(file_path)
            if _detect_archive_type(path) != "zip":
                return err("zip_scan_headers only supports ZIP-like archives")
            validate_count(max_entries, 1, 5000)
            return ok(_scan_zip_headers(path, max_entries))
        except Exception as exc:
            return err(f"zip_scan_headers failed: {exc}")

    @mcp.tool()
    def zip_password_probe(
        file_path: str,
        password: str = "",
        max_entries: int = 200,
    ) -> Dict[str, Any]:
        """Probe whether a ZIP looks truly encrypted, pseudo-encrypted, or structurally damaged."""
        try:
            validate_count(max_entries, 1, 5000)
            path = ensure_file(file_path)
            if _detect_archive_type(path) != "zip":
                return err("zip_password_probe only supports ZIP-like archives")

            scan = _scan_zip_headers(path, max_entries)
            blob = path.read_bytes()
            entries: List[Dict[str, Any]] = []
            pseudo_count = 0
            zipcrypto_count = 0
            recoverable_count = 0
            password_working_count = 0
            recommendations: List[str] = []

            scan_index = {
                (str(entry["name"]), int(entry["header_offset"])): entry
                for entry in scan["entries"]
            }

            with zipfile.ZipFile(path) as archive:
                infos = archive.infolist()[:max_entries]
                for info in infos:
                    key = (info.filename, info.header_offset)
                    scan_entry = scan_index.get(key, {})
                    local_header = scan_entry.get("local_header", {})
                    local_flags = local_header.get("flag_bits") if isinstance(local_header, dict) else None
                    local_method_id = local_header.get("compression_method") if isinstance(local_header, dict) else None

                    central_encrypted = bool(info.flag_bits & 0x1)
                    local_encrypted = bool(local_flags & 0x1) if isinstance(local_flags, int) else None
                    likely_pseudo = central_encrypted and local_encrypted is False
                    likely_zipcrypto = central_encrypted and (local_encrypted is True or local_encrypted is None)

                    open_status = "not_attempted"
                    password_works = False
                    if not info.is_dir():
                        try:
                            with archive.open(info, pwd=password.encode("utf-8") if password else None) as source:
                                source.read(64)
                            open_status = "ok"
                            password_works = True
                        except Exception as exc:
                            open_status = f"{type(exc).__name__}: {exc}"

                    recoverable_without_password = False
                    recover_strategy = None
                    recover_error = None
                    if not info.is_dir():
                        try:
                            recovered = _recover_zip_entry(blob, info)
                            recoverable_without_password = True
                            recover_strategy = recovered["strategy"]
                        except Exception as exc:
                            recover_error = str(exc)

                    if likely_pseudo:
                        pseudo_count += 1
                    if likely_zipcrypto:
                        zipcrypto_count += 1
                    if recoverable_without_password:
                        recoverable_count += 1
                    if password_works:
                        password_working_count += 1

                    next_step = "inspect_manually"
                    if likely_pseudo and recoverable_without_password:
                        next_step = "use zip_recover_entries"
                    elif likely_zipcrypto and BKCRACK_EXE is not None:
                        next_step = "use zip_bkcrack_attack with known plaintext"
                    elif central_encrypted and password:
                        next_step = "use archive_extract with the supplied password"
                    elif central_encrypted:
                        next_step = "supply password or attack with bkcrack if ZipCrypto"

                    entries.append(
                        {
                            "name": info.filename,
                            "central_encrypted": central_encrypted,
                            "local_encrypted": local_encrypted,
                            "compression_central": _zip_compression_name(info.compress_type),
                            "compression_central_id": info.compress_type,
                            "compression_local": _zip_compression_name(local_method_id) if isinstance(local_method_id, int) else None,
                            "compression_local_id": local_method_id,
                            "anomalies": scan_entry.get("anomalies", []),
                            "likely_pseudo_encryption": likely_pseudo,
                            "likely_zipcrypto": likely_zipcrypto,
                            "recoverable_without_password": recoverable_without_password,
                            "recover_strategy": recover_strategy,
                            "recover_error": recover_error,
                            "zipfile_open_status": open_status,
                            "password_works": password_works,
                            "recommended_next_step": next_step,
                        }
                    )

            if pseudo_count:
                recommendations.append("Detected entries that look pseudo-encrypted or have mismatched local/central flags.")
            if recoverable_count:
                recommendations.append("zip_recover_entries can likely recover at least one entry without a password.")
            if zipcrypto_count and BKCRACK_EXE is not None:
                recommendations.append("ZipCrypto-like entries were found; bkcrack-based known-plaintext attack is available.")
            if not recommendations:
                recommendations.append("No obvious pseudo-encryption pattern was detected; use archive_extract or a valid password if needed.")

            return ok(
                {
                    "file_path": str(path),
                    "entry_count": len(entries),
                    "pseudo_encryption_entry_count": pseudo_count,
                    "zipcrypto_candidate_count": zipcrypto_count,
                    "recoverable_without_password_count": recoverable_count,
                    "password_working_count": password_working_count,
                    "recommendations": recommendations,
                    "entries": entries,
                }
            )
        except Exception as exc:
            return err(f"zip_password_probe failed: {exc}")

    @mcp.tool()
    def zip_recover_entries(
        file_path: str,
        output_dir: str = "",
        pattern: str = "*",
        overwrite: bool = False,
        max_entries: int = 200,
    ) -> Dict[str, Any]:
        """Recover ZIP members from central-directory metadata even when local headers are damaged."""
        try:
            validate_count(max_entries, 1, 5000)
            path = ensure_file(file_path)
            if _detect_archive_type(path) != "zip":
                return err("zip_recover_entries only supports ZIP-like archives")
            destination_root = Path(output_dir).expanduser().resolve() if output_dir else _default_output_dir(path, "recovered")
            destination_root.mkdir(parents=True, exist_ok=True)
            blob = path.read_bytes()
            recovered: List[Dict[str, Any]] = []
            failed: List[Dict[str, str]] = []

            with zipfile.ZipFile(path) as archive:
                infos = [info for info in archive.infolist() if fnmatch.fnmatch(info.filename, pattern)]
                infos = infos[:max_entries]
                for info in infos:
                    if info.is_dir():
                        target_dir = _resolve_output_path(destination_root, info.filename)
                        target_dir.mkdir(parents=True, exist_ok=True)
                        recovered.append({"name": info.filename, "path": str(target_dir), "type": "directory"})
                        continue
                    try:
                        entry = _recover_zip_entry(blob, info)
                        output_path = _safe_write_member_bytes(destination_root, info.filename, entry.pop("data"), overwrite)
                        entry["path"] = str(output_path)
                        recovered.append(entry)
                    except Exception as exc:
                        failed.append({"name": info.filename, "error": str(exc)})

            return ok({"file_path": str(path), "output_dir": str(destination_root), "pattern": pattern, "recovered_count": len(recovered), "failed_count": len(failed), "recovered_entries": recovered, "failed_entries": failed})
        except Exception as exc:
            return err(f"zip_recover_entries failed: {exc}")

    @mcp.tool()
    def zip_password_bruteforce(
        file_path: str,
        wordlist_path: str = "",
        charset: str = "",
        min_length: int = 1,
        max_length: int = 4,
        stop_after: int = 200000,
        timeout_seconds: int = 600,
    ) -> Dict[str, Any]:
        """Bruteforce ZIP passwords using either a wordlist or a small charset search."""
        try:
            if SEVEN_ZIP_EXE is None:
                return err("zip_password_bruteforce requires 7z.exe")
            validate_count(timeout_seconds, 1, 7200)
            validate_count(stop_after, 1, 5_000_000)
            path = ensure_file(file_path)
            if _detect_archive_type(path) != "zip":
                return err("zip_password_bruteforce only supports ZIP-like archives")
            candidates: Iterable[str]
            metadata: Dict[str, Any] = {"mode": "charset"}

            if wordlist_path:
                wordlist = ensure_file(wordlist_path)
                metadata = {"mode": "wordlist", "wordlist_path": str(wordlist)}
                def iter_wordlist() -> Iterable[str]:
                    with wordlist.open("r", encoding="utf-8", errors="replace") as handle:
                        for line in handle:
                            yield line.rstrip("\r\n")
                candidates = iter_wordlist()
            else:
                if not charset:
                    return err("provide either wordlist_path or charset")
                pattern = _charset_pattern(charset)
                if not pattern:
                    return err("charset resolved to an empty alphabet")
                if min_length < 1 or max_length < min_length or max_length > 8:
                    return err("length range must satisfy 1 <= min_length <= max_length <= 8")
                metadata = {"mode": "charset", "charset": charset, "resolved_charset": pattern, "min_length": min_length, "max_length": max_length}
                def iter_charset() -> Iterable[str]:
                    for length in range(min_length, max_length + 1):
                        for combo in itertools.product(pattern, repeat=length):
                            yield "".join(combo)
                candidates = iter_charset()

            attempts = 0
            for password in candidates:
                if attempts >= stop_after:
                    break
                attempts += 1
                command = [str(SEVEN_ZIP_EXE), "t", str(path), f"-p{password}", "-y"]
                completed = _run_command(command, timeout_seconds)
                if completed.returncode == 0 and "Everything is Ok" in completed.stdout:
                    return ok({"file_path": str(path), "attempts": attempts, "password": password, **metadata})

            return ok({"file_path": str(path), "attempts": attempts, "password": None, "stopped_after_limit": attempts >= stop_after, **metadata})
        except Exception as exc:
            return err(f"zip_password_bruteforce failed: {exc}")

    @mcp.tool()
    def zip_crc32_bruteforce(
        crc32_hex: str,
        length: int,
        charset: str = "digits",
        prefix: str = "",
        suffix: str = "",
        max_results: int = 20,
    ) -> Dict[str, Any]:
        """Bruteforce short plaintext from a target CRC32 using a small charset search."""
        try:
            validate_count(length, 1, 8)
            validate_count(max_results, 1, 1000)
            alphabet = _charset_pattern(charset)
            if not alphabet:
                return err("charset resolved to an empty alphabet")
            target_crc = int(crc32_hex.strip().lower().replace("0x", ""), 16)
            core_length = length - len(prefix) - len(suffix)
            if core_length < 0:
                return err("prefix and suffix are longer than the target length")
            results: list[dict[str, Any]] = []
            attempts = 0
            for combo in itertools.product(alphabet, repeat=core_length):
                candidate = f"{prefix}{''.join(combo)}{suffix}"
                attempts += 1
                current_crc = binascii.crc32(candidate.encode("utf-8")) & 0xFFFFFFFF
                if current_crc == target_crc:
                    results.append({"plaintext": candidate, "crc32_hex": f"{current_crc:08x}"})
                    if len(results) >= max_results:
                        break
            return ok({"target_crc32_hex": f"{target_crc:08x}", "length": length, "attempts": attempts, "matches": results})
        except Exception as exc:
            return err(f"zip_crc32_bruteforce failed: {exc}")

    @mcp.tool()
    def zip_bkcrack_attack(
        cipher_zip: str,
        cipher_entry: str,
        plain_file: str = "",
        plain_zip: str = "",
        plain_entry: str = "",
        offset: int = 0,
        truncate: int = 0,
        timeout_seconds: int = 600,
    ) -> Dict[str, Any]:
        """Run bkcrack known-plaintext attack against a ZipCrypto entry."""
        try:
            if BKCRACK_EXE is None:
                return err("zip_bkcrack_attack requires bkcrack.exe")
            validate_count(timeout_seconds, 1, 7200)
            cipher_path = ensure_file(cipher_zip)
            if not plain_file and not (plain_zip and plain_entry):
                return err("provide either plain_file or both plain_zip and plain_entry")
            command = [str(BKCRACK_EXE), "-C", str(cipher_path), "-c", cipher_entry]
            if plain_file:
                command.extend(["-p", str(ensure_file(plain_file))])
            else:
                command.extend(["-P", str(ensure_file(plain_zip)), "-p", plain_entry])
            if offset:
                command.extend(["-o", str(offset)])
            if truncate > 0:
                command.extend(["-t", str(truncate)])
            completed = _run_command(command, timeout_seconds)
            parsed = _parse_bkcrack_output(completed.stdout)
            return ok({"command": command, "exit_code": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr, "parsed": parsed})
        except Exception as exc:
            return err(f"zip_bkcrack_attack failed: {exc}")

    @mcp.tool()
    def zip_bkcrack_unlock(
        cipher_zip: str,
        key_x: str,
        key_y: str,
        key_z: str,
        output_archive: str,
        timeout_seconds: int = 600,
    ) -> Dict[str, Any]:
        """Create a decrypted copy of a ZipCrypto archive using recovered bkcrack keys."""
        try:
            if BKCRACK_EXE is None:
                return err("zip_bkcrack_unlock requires bkcrack.exe")
            validate_count(timeout_seconds, 1, 7200)
            cipher_path = ensure_file(cipher_zip)
            output_path = Path(output_archive).expanduser().resolve()
            output_path.parent.mkdir(parents=True, exist_ok=True)
            command = [str(BKCRACK_EXE), "-C", str(cipher_path), "-k", key_x, key_y, key_z, "-D", str(output_path)]
            completed = _run_command(command, timeout_seconds)
            return ok({"command": command, "exit_code": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr, "output_archive": str(output_path)})
        except Exception as exc:
            return err(f"zip_bkcrack_unlock failed: {exc}")

    @mcp.tool()
    def zip_bkcrack_recover_password(
        key_x: str,
        key_y: str,
        key_z: str,
        charset: str = "?p",
        length: str = "",
        timeout_seconds: int = 600,
    ) -> Dict[str, Any]:
        """Recover a ZipCrypto password from known bkcrack keys."""
        try:
            if BKCRACK_EXE is None:
                return err("zip_bkcrack_recover_password requires bkcrack.exe")
            validate_count(timeout_seconds, 1, 7200)
            command = [str(BKCRACK_EXE), "-k", key_x, key_y, key_z, "-b", charset]
            if length:
                command.extend(["-l", length])
            completed = _run_command(command, timeout_seconds)
            parsed = _parse_bkcrack_output(completed.stdout)
            return ok({"command": command, "exit_code": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr, "parsed": parsed})
        except Exception as exc:
            return err(f"zip_bkcrack_recover_password failed: {exc}")
