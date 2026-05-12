from __future__ import annotations

import bz2
import gzip
import hashlib
import json
import lzma
import mimetypes
import os
import re
import subprocess
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Any, Dict, List

from mcp.server.fastmcp import FastMCP

from tools.archive_tools import _detect_archive_type, _scan_zip_headers
from tools.common import ToolRegistrationContext, ensure_file, err, normalize_base64_padding, ok, validate_count
from tools.encoding_tools import COMMON_FLAG_REGEX, _apply_common_decoders, _score_text
from tools.file_tools import _analyze_extension_mismatch, _extract_strings_entries, _guess_encoding_candidates, _scan_magic_signatures
from tools.image_tools import ExifTags, HAS_CV2, HAS_PIL, HAS_PYZBAR, Image, _scan_with_opencv, zbar_decode
from tools.stego_tools import (
    GIF_TRAILER,
    JPEG_EOI,
    PNG_SIGNATURE,
    STEGHIDE_EXE,
    ZERO_WIDTH_BITS,
    _best_text_views,
    _image_eof_offset,
    _pack_bits,
    _startupinfo,
)
from tools.traffic_tools import TSHARK_EXE, _run_tshark

try:
    from PIL import ImageChops, ImageSequence
except Exception:
    ImageChops = None  # type: ignore[assignment]
    ImageSequence = None  # type: ignore[assignment]


GPS_INFO_TAG = 34853
DEFAULT_FLAG_PATTERNS = [
    r"(?:flag|ctf|key|dasctf|actf|pctf|hfctf|hitcon)\{[^{}\n]{0,256}\}",
    r"(?:FLAG|CTF|KEY)\[[^\]\n]{0,256}\]",
]


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "compat_pillow": HAS_PIL,
        "compat_pyzbar": HAS_PYZBAR,
        "compat_tshark": TSHARK_EXE is not None,
        "compat_steghide": STEGHIDE_EXE is not None,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "detect_file_type": True,
        "file_hashes": True,
        "strings_structured": True,
        "file_header_detect_mismatch": True,
        "compress_probe": True,
        "flag_search_file": True,
        "steghide_info": STEGHIDE_EXE is not None,
        "gif_frame_diff": HAS_PIL and ImageSequence is not None and ImageChops is not None,
        "scan_qr_barcode": HAS_PIL and (HAS_PYZBAR or HAS_CV2),
        "exif_map": HAS_PIL,
        "coordinate_cipher_decode": True,
        "zip_info_detailed": True,
        "pcap_extract_files": TSHARK_EXE is not None,
        "detect_encoding": True,
        "auto_decode_text": True,
        "guess_encoding_chain": True,
    }


def _ratio_to_float(value: Any) -> float:
    try:
        return float(value)
    except Exception:
        if isinstance(value, tuple) and len(value) == 2 and value[1]:
            return float(value[0]) / float(value[1])
        raise


def _gps_ifd_from_image(image: "Image.Image") -> Dict[Any, Any]:
    raw_exif = image.getexif()
    if not raw_exif:
        return {}
    try:
        gps_ifd = raw_exif.get_ifd(GPS_INFO_TAG)
        if gps_ifd:
            return dict(gps_ifd)
    except Exception:
        pass
    try:
        value = raw_exif.get(GPS_INFO_TAG)
        if isinstance(value, dict):
            return value
    except Exception:
        pass
    return {}


def _gps_tuple_to_decimal(values: Any, ref: str) -> float:
    if not isinstance(values, (list, tuple)) or len(values) != 3:
        raise ValueError("invalid GPS tuple")
    degrees = _ratio_to_float(values[0])
    minutes = _ratio_to_float(values[1])
    seconds = _ratio_to_float(values[2])
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    if ref.upper() in {"S", "W"}:
        decimal = -decimal
    return decimal


def _reverse_geocode(latitude: float, longitude: float, timeout_seconds: int) -> Dict[str, Any]:
    params = urllib.parse.urlencode(
        {
            "lat": latitude,
            "lon": longitude,
            "format": "jsonv2",
            "zoom": 10,
            "addressdetails": 1,
        }
    )
    request = urllib.request.Request(
        f"https://nominatim.openstreetmap.org/reverse?{params}",
        headers={"User-Agent": "misc-mcp/1.19.0 (compat-tools)"},
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def _parse_coordinate_pairs(text: str) -> List[tuple[float, float]]:
    pairs: list[tuple[float, float]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        line = re.sub(r"[()]", " ", line)
        parts = [part for part in re.split(r"[\s,;|/]+", line) if part]
        if len(parts) < 2:
            continue
        try:
            latitude = float(parts[0])
            longitude = float(parts[1])
        except ValueError:
            continue
        pairs.append((latitude, longitude))
    return pairs


def _compile_flag_patterns(patterns: str) -> list[re.Pattern[str]]:
    values = [pattern.strip() for pattern in patterns.splitlines() if pattern.strip()]
    if not values:
        values = DEFAULT_FLAG_PATTERNS
    return [re.compile(pattern, re.IGNORECASE) for pattern in values]


def _best_text_from_common_attempts(text: str, max_rounds: int, top_n: int) -> list[dict[str, Any]]:
    validate_count(max_rounds, 1, 6)
    validate_count(top_n, 1, 100)
    seen = {text}
    queue: list[tuple[str, list[str]]] = [(text, [])]
    candidates: list[dict[str, Any]] = []

    while queue:
        current, chain = queue.pop(0)
        if len(chain) >= max_rounds:
            continue
        for method, decoded in _apply_common_decoders(current, include_rot=True):
            if decoded in seen:
                continue
            seen.add(decoded)
            new_chain = [*chain, method]
            candidates.append(
                {
                    "chain": new_chain,
                    "decoded": decoded,
                    "score": round(_score_text(decoded), 4),
                }
            )
            queue.append((decoded, new_chain))

    candidates.sort(key=lambda item: float(item["score"]), reverse=True)
    return candidates[:top_n]


def register_compat_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def detect_file_type(file_path: str, sample_bytes: int = 1_000_000) -> Dict[str, Any]:
        """Detect the likely file type from magic signatures and basic MIME hints."""
        try:
            validate_count(sample_bytes, 64, 20_000_000)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                data = handle.read(sample_bytes)
            signature_hits = _scan_magic_signatures(data, 20)
            primary_hit = next((item for item in signature_hits if int(item["offset"]) == 0), None)
            mime_type, encoding = mimetypes.guess_type(str(path))
            return ok(
                {
                    "file_path": str(path),
                    "mime_type": mime_type,
                    "encoding_hint": encoding,
                    "primary_signature": primary_hit,
                    "signature_hits": signature_hits,
                    "detected_type": primary_hit["description"] if primary_hit else "unknown",
                }
            )
        except Exception as exc:
            return err(f"detect_file_type failed: {exc}")

    @mcp.tool()
    def file_hashes(file_path: str) -> Dict[str, Any]:
        """Calculate MD5, SHA1, and SHA256 for a file."""
        try:
            path = ensure_file(file_path)
            hashes = {
                "md5": hashlib.md5(),
                "sha1": hashlib.sha1(),
                "sha256": hashlib.sha256(),
            }
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    for digest in hashes.values():
                        digest.update(chunk)
            return ok({name: digest.hexdigest() for name, digest in hashes.items()})
        except Exception as exc:
            return err(f"file_hashes failed: {exc}")

    @mcp.tool()
    def strings_structured(
        file_path: str,
        min_length: int = 4,
        include_unicode: bool = True,
        max_results: int = 2000,
    ) -> Dict[str, Any]:
        """Extract printable strings in structured form with offsets and encoding hints."""
        try:
            validate_count(min_length, 1, 4096)
            validate_count(max_results, 1, 50000)
            path = ensure_file(file_path)
            data = path.read_bytes()
            entries, truncated = _extract_strings_entries(data, min_length, include_unicode, False, max_results)
            return ok(
                {
                    "file_path": str(path),
                    "count": len(entries),
                    "truncated": truncated,
                    "entries": entries,
                }
            )
        except Exception as exc:
            return err(f"strings_structured failed: {exc}")

    @mcp.tool()
    def file_header_detect_mismatch(file_path: str, sample_bytes: int = 1_000_000) -> Dict[str, Any]:
        """Check whether a file extension appears to mismatch its leading magic signature."""
        try:
            validate_count(sample_bytes, 64, 20_000_000)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                data = handle.read(sample_bytes)
            signature_hits = _scan_magic_signatures(data, 20)
            warning = _analyze_extension_mismatch(path, signature_hits)
            return ok(
                {
                    "file_path": str(path),
                    "has_mismatch": warning is not None,
                    "warning": warning,
                    "signature_hits": signature_hits,
                }
            )
        except Exception as exc:
            return err(f"file_header_detect_mismatch failed: {exc}")

    @mcp.tool()
    def compress_probe(file_path: str) -> Dict[str, Any]:
        """Try raw zlib/gzip/bz2/lzma decompression against a file blob and rank successes."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            handlers = [
                ("zlib", zlib.decompress),
                ("gzip", gzip.decompress),
                ("bz2", bz2.decompress),
                ("lzma", lzma.decompress),
            ]
            matches: list[dict[str, Any]] = []
            for name, handler in handlers:
                try:
                    payload = handler(data)
                except Exception:
                    continue
                matches.append(
                    {
                        "compression": name,
                        "decompressed_size": len(payload),
                        "preview": _best_text_views(payload[:4096]),
                    }
                )
            return ok({"file_path": str(path), "match_count": len(matches), "matches": matches})
        except Exception as exc:
            return err(f"compress_probe failed: {exc}")

    @mcp.tool()
    def flag_search_file(file_path: str, patterns: str = "") -> Dict[str, Any]:
        """Search a file for likely flag formats across raw and extracted text views."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            regexes = _compile_flag_patterns(patterns)
            candidates: list[tuple[str, str, int]] = []
            raw_text = data.decode("latin-1", errors="replace")
            candidates.append(("raw_latin1", raw_text, 0))
            strings, _ = _extract_strings_entries(data, 4, True, True, 5000)
            for item in strings:
                candidates.append((str(item["encoding"]), str(item["text"]), int(item["offset"])))

            results: list[dict[str, Any]] = []
            seen: set[tuple[str, str, int]] = set()
            for source, text, offset in candidates:
                for regex in regexes:
                    for match in regex.finditer(text):
                        key = (source, match.group(0), offset)
                        if key in seen:
                            continue
                        seen.add(key)
                        results.append(
                            {
                                "source": source,
                                "offset": offset,
                                "match": match.group(0),
                                "pattern": regex.pattern,
                            }
                        )
            return ok({"file_path": str(path), "match_count": len(results), "matches": results})
        except Exception as exc:
            return err(f"flag_search_file failed: {exc}")

    @mcp.tool()
    def steghide_info(file_path: str, password: str = "", timeout_seconds: int = 60) -> Dict[str, Any]:
        """Inspect a JPEG/BMP file with steghide info output, optionally using a password."""
        try:
            if STEGHIDE_EXE is None:
                return err("steghide_info requires steghide.exe")
            validate_count(timeout_seconds, 1, 3600)
            path = ensure_file(file_path)
            command = [str(STEGHIDE_EXE), "info", str(path)]
            if password:
                command[2:2] = ["-p", password]
            completed = subprocess.run(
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
            return ok(
                {
                    "file_path": str(path),
                    "exit_code": completed.returncode,
                    "stdout": completed.stdout,
                    "stderr": completed.stderr,
                }
            )
        except Exception as exc:
            return err(f"steghide_info failed: {exc}")

    @mcp.tool()
    def gif_frame_diff(file_path: str, output_dir: str) -> Dict[str, Any]:
        """Generate frame-to-frame difference images for a GIF or APNG."""
        try:
            if not HAS_PIL or ImageSequence is None or ImageChops is None:
                return err("gif_frame_diff requires Pillow")
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            outputs: list[str] = []
            with Image.open(path) as image:
                frames = [frame.convert("RGBA").copy() for frame in ImageSequence.Iterator(image)]
            if len(frames) < 2:
                return ok({"file_path": str(path), "diff_count": 0, "outputs": []})
            for index in range(1, len(frames)):
                diff = ImageChops.difference(frames[index - 1], frames[index])
                output = target_dir / f"frame_diff_{index:03d}.png"
                diff.save(output)
                outputs.append(str(output))
            return ok({"file_path": str(path), "diff_count": len(outputs), "outputs": outputs})
        except Exception as exc:
            return err(f"gif_frame_diff failed: {exc}")

    @mcp.tool()
    def scan_qr_barcode(file_path: str) -> Dict[str, Any]:
        """Compatibility wrapper for QR and barcode scanning."""
        try:
            if not HAS_PIL:
                return err("scan_qr_barcode requires Pillow")
            path = ensure_file(file_path)
            payload: list[Dict[str, object]] = []
            if HAS_PYZBAR:
                with Image.open(path) as image:
                    results = zbar_decode(image)
                for item in results:
                    payload.append(
                        {
                            "type": item.type,
                            "engine": "pyzbar",
                            "data": item.data.decode("utf-8", errors="replace"),
                            "rect": {
                                "left": item.rect.left,
                                "top": item.rect.top,
                                "width": item.rect.width,
                                "height": item.rect.height,
                            },
                        }
                    )
            if not payload:
                payload = _scan_with_opencv(path)
            return ok({"count": len(payload), "results": payload})
        except Exception as exc:
            return err(f"scan_qr_barcode failed: {exc}")

    @mcp.tool()
    def exif_map(file_path: str, timeout_seconds: int = 15) -> Dict[str, Any]:
        """Extract EXIF GPS information and build map/reverse-geocode hints when present."""
        try:
            if not HAS_PIL:
                return err("exif_map requires Pillow")
            validate_count(timeout_seconds, 1, 120)
            path = ensure_file(file_path)
            with Image.open(path) as image:
                gps_ifd = _gps_ifd_from_image(image)
            if not gps_ifd:
                return err("no GPS EXIF data found")

            lat_values = gps_ifd.get(2)
            lat_ref = gps_ifd.get(1, "N")
            lon_values = gps_ifd.get(4)
            lon_ref = gps_ifd.get(3, "E")
            if lat_values is None or lon_values is None:
                return err("GPS EXIF data is incomplete")

            latitude = _gps_tuple_to_decimal(lat_values, str(lat_ref))
            longitude = _gps_tuple_to_decimal(lon_values, str(lon_ref))
            reverse = _reverse_geocode(latitude, longitude, timeout_seconds)
            return ok(
                {
                    "file_path": str(path),
                    "latitude": latitude,
                    "longitude": longitude,
                    "google_maps_url": f"https://maps.google.com/?q={latitude},{longitude}",
                    "openstreetmap_url": f"https://www.openstreetmap.org/?mlat={latitude}&mlon={longitude}#map=15/{latitude}/{longitude}",
                    "reverse_geocode": reverse,
                }
            )
        except Exception as exc:
            return err(f"exif_map failed: {exc}")

    @mcp.tool()
    def coordinate_cipher_decode(coordinates: str, timeout_seconds: int = 15) -> Dict[str, Any]:
        """Reverse geocode coordinate pairs and collect city-name initials for misc challenge workflows."""
        try:
            validate_count(timeout_seconds, 1, 120)
            pairs = _parse_coordinate_pairs(coordinates)
            if not pairs:
                return err("failed to parse any coordinate pairs")
            records: list[dict[str, Any]] = []
            initials: list[str] = []
            for latitude, longitude in pairs:
                reverse = _reverse_geocode(latitude, longitude, timeout_seconds)
                address = reverse.get("address", {}) if isinstance(reverse, dict) else {}
                city = (
                    address.get("city")
                    or address.get("town")
                    or address.get("village")
                    or address.get("county")
                    or reverse.get("name")
                    or ""
                )
                initial = str(city).strip()[:1].upper() if city else "?"
                initials.append(initial)
                records.append(
                    {
                        "latitude": latitude,
                        "longitude": longitude,
                        "city_hint": city,
                        "initial": initial,
                        "reverse_geocode": reverse,
                    }
                )
            return ok({"count": len(records), "decoded_initials": "".join(initials), "records": records})
        except Exception as exc:
            return err(f"coordinate_cipher_decode failed: {exc}")

    @mcp.tool()
    def zip_info_detailed(file_path: str, max_entries: int = 200) -> Dict[str, Any]:
        """Return a detailed ZIP-oriented report that combines type detection and header scan results."""
        try:
            validate_count(max_entries, 1, 5000)
            path = ensure_file(file_path)
            archive_type = _detect_archive_type(path)
            if archive_type != "zip":
                return err(f"zip_info_detailed only supports ZIP-like archives; detected `{archive_type}`")
            header_scan = _scan_zip_headers(path, max_entries)
            encrypted_count = sum(1 for entry in header_scan.get("entries", []) if entry.get("encrypted"))
            anomaly_count = len(header_scan.get("anomalies", []))
            return ok(
                {
                    "file_path": str(path),
                    "archive_type": archive_type,
                    "entry_count": header_scan.get("entry_count", 0),
                    "encrypted_count": encrypted_count,
                    "anomaly_count": anomaly_count,
                    "header_scan": header_scan,
                }
            )
        except Exception as exc:
            return err(f"zip_info_detailed failed: {exc}")

    @mcp.tool()
    def pcap_extract_files(
        file_path: str,
        protocol: str = "http",
        output_dir: str = "compat_exported_objects",
        timeout_seconds: int = 180,
    ) -> Dict[str, Any]:
        """Export protocol objects from a PCAP using tshark, matching the older misc-mcp workflow."""
        try:
            if TSHARK_EXE is None:
                return err("pcap_extract_files requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            path = ensure_file(file_path)
            destination = Path(output_dir).expanduser().resolve()
            destination.mkdir(parents=True, exist_ok=True)
            completed = _run_tshark(str(path), ["--export-objects", f"{protocol},{destination}"], timeout_seconds)
            if completed.returncode != 0:
                return err(f"pcap_extract_files failed: {completed.stderr or completed.stdout}")
            files = [str(item) for item in destination.rglob("*") if item.is_file()]
            return ok({"file_path": str(path), "protocol": protocol, "output_dir": str(destination), "count": len(files), "files": files})
        except Exception as exc:
            return err(f"pcap_extract_files failed: {exc}")

    @mcp.tool()
    def detect_encoding(file_path: str, sample_bytes: int = 65536, max_candidates: int = 8) -> Dict[str, Any]:
        """Compatibility wrapper for encoding detection on a file sample."""
        try:
            validate_count(sample_bytes, 32, 5_000_000)
            validate_count(max_candidates, 1, 50)
            path = ensure_file(file_path)
            with path.open("rb") as handle:
                data = handle.read(sample_bytes)
            candidates = _guess_encoding_candidates(data, max_candidates)
            return ok({"file_path": str(path), "sample_bytes": len(data), "candidates": candidates})
        except Exception as exc:
            return err(f"detect_encoding failed: {exc}")

    @mcp.tool()
    def auto_decode_text(text: str, max_rounds: int = 3, top_n: int = 20) -> Dict[str, Any]:
        """Compatibility wrapper that ranks common decoding attempts for a text blob."""
        try:
            candidates = _best_text_from_common_attempts(text, max_rounds, top_n)
            return ok({"input": text, "count": len(candidates), "results": candidates})
        except Exception as exc:
            return err(f"auto_decode_text failed: {exc}")

    @mcp.tool()
    def guess_encoding_chain(text: str, max_depth: int = 3, target_regex: str = COMMON_FLAG_REGEX) -> Dict[str, Any]:
        """Search multi-step decoding chains for readable text or likely flags."""
        try:
            validate_count(max_depth, 1, 6)
            compiled_target = re.compile(target_regex, re.IGNORECASE)
            queue: list[tuple[str, list[str]]] = [(text, [])]
            seen = {text}
            results: list[dict[str, Any]] = []

            while queue:
                current, chain = queue.pop(0)
                if len(chain) >= max_depth:
                    continue
                for method, decoded in _apply_common_decoders(current, include_rot=True):
                    if decoded in seen:
                        continue
                    seen.add(decoded)
                    new_chain = [*chain, method]
                    result = {
                        "chain": new_chain,
                        "decoded": decoded,
                        "score": round(_score_text(decoded), 4),
                        "matches_target": compiled_target.search(decoded) is not None,
                    }
                    results.append(result)
                    queue.append((decoded, new_chain))

            results.sort(key=lambda item: (not bool(item["matches_target"]), -float(item["score"])))
            return ok({"input": text, "count": len(results), "results": results[:50]})
        except Exception as exc:
            return err(f"guess_encoding_chain failed: {exc}")
