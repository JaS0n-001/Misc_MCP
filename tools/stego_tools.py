from __future__ import annotations

import base64
import os
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, missing_dependency, ok, validate_count

try:
    from PIL import Image, ImageEnhance, ImageOps, ImageSequence

    HAS_PIL = True
except Exception:
    Image = None  # type: ignore[assignment]
    ImageEnhance = None  # type: ignore[assignment]
    ImageOps = None  # type: ignore[assignment]
    ImageSequence = None  # type: ignore[assignment]
    HAS_PIL = False

try:
    import numpy as np

    HAS_NUMPY = True
except Exception:
    np = None  # type: ignore[assignment]
    HAS_NUMPY = False


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_EOI = b"\xff\xd9"
GIF_TRAILER = b"\x3b"
ZERO_WIDTH_BITS = {
    "\u200b": "0",
    "\u200c": "1",
    "\u200d": "",
    "\ufeff": "",
    "\u2060": "",
}
HOMOGLYPH_MAP = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0445": "x",
    "\u0456": "i",
    "\u04cf": "l",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u03bf": "o",
}
STEGHIDE_EXE = None
for candidate in (
    os.getenv("MISC_MCP_STEGHIDE_EXE", ""),
    r"E:\ctftool\steghide\steghide.exe",
    r"E:\ctftool\密码破解\steghide\steghide.exe",
    shutil.which("steghide") or "",
):
    if candidate and Path(candidate).expanduser().exists():
        STEGHIDE_EXE = str(Path(candidate).expanduser().resolve())
        break


def get_dependency_flags() -> Dict[str, bool]:
    return {"pillow": HAS_PIL, "numpy": HAS_NUMPY, "steghide_exe": STEGHIDE_EXE is not None}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "image_append_extract": HAS_PIL,
        "png_chunk_scan": True,
        "png_dimension_bruteforce": HAS_PIL,
        "image_channel_split": HAS_PIL,
        "image_channel_swap": HAS_PIL,
        "image_enhance": HAS_PIL,
        "image_bit_plane_export": HAS_PIL,
        "image_histogram": HAS_PIL,
        "gif_extract_frames": HAS_PIL,
        "gif_palette_analyze": HAS_PIL,
        "image_pixel_decode": HAS_PIL,
        "image_lsb_scan": HAS_PIL,
        "image_blind_watermark_dft": HAS_PIL and HAS_NUMPY,
        "base64_padding_stego_extract": True,
        "steghide_extract": STEGHIDE_EXE is not None,
        "steghide_bruteforce": STEGHIDE_EXE is not None,
        "zero_width_extract": True,
        "snow_whitespace_extract": True,
        "unicode_homoglyph_normalize": True,
    }


def _ensure_pillow(feature: str) -> Optional[Dict[str, object]]:
    if HAS_PIL:
        return None
    return missing_dependency(feature, "Pillow", "Install `Pillow` to enable this stego/image workflow.")


def _pack_bits(bit_string: str) -> bytes:
    usable = len(bit_string) - (len(bit_string) % 8)
    return bytes(int(bit_string[index : index + 8], 2) for index in range(0, usable, 8))


def _best_text_views(data: bytes) -> dict[str, Any]:
    try:
        utf8 = data.decode("utf-8")
    except Exception:
        utf8 = None
    try:
        latin1 = data.decode("latin-1")
    except Exception:
        latin1 = None
    printable_ratio = (sum(32 <= byte <= 126 or byte in {9, 10, 13} for byte in data) / len(data)) if data else 0.0
    return {
        "length": len(data),
        "hex": data.hex(),
        "utf8": utf8,
        "latin1": latin1,
        "printable_ratio": round(printable_ratio, 4),
    }


def _text_score(value: str) -> float:
    if not value:
        return 0.0
    printable_ratio = sum(ch.isprintable() or ch in "\r\n\t" for ch in value) / max(1, len(value))
    token_bonus = 0.0
    lowered = value.lower()
    for token in ("flag", "ctf", "http", "png", "jpg", "gif", "key"):
        token_bonus += lowered.count(token) * 5.0
    return printable_ratio * 20.0 + token_bonus


def _image_eof_offset(path: Path, data: bytes) -> Optional[int]:
    suffix = path.suffix.lower()
    if data.startswith(PNG_SIGNATURE):
        offset = 8
        while offset + 12 <= len(data):
            length = struct.unpack(">I", data[offset : offset + 4])[0]
            chunk_type = data[offset + 4 : offset + 8]
            chunk_end = offset + 12 + length
            if chunk_end > len(data):
                return None
            if chunk_type == b"IEND":
                return chunk_end
            offset = chunk_end
        return None
    if suffix in {".jpg", ".jpeg"}:
        marker = data.rfind(JPEG_EOI)
        return marker + 2 if marker >= 0 else None
    if suffix == ".gif":
        marker = data.rfind(GIF_TRAILER)
        return marker + 1 if marker >= 0 else None
    if suffix == ".bmp" and len(data) >= 6:
        declared_size = struct.unpack("<I", data[2:6])[0]
        if 0 < declared_size <= len(data):
            return declared_size
    return None


def _startupinfo() -> Optional[subprocess.STARTUPINFO]:
    if os.name != "nt":
        return None
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return startupinfo


def _png_parse_ihdr(data: bytes) -> dict[str, int]:
    if not data.startswith(PNG_SIGNATURE) or len(data) < 33:
        raise ValueError("not a valid PNG header")
    if data[12:16] != b"IHDR":
        raise ValueError("missing IHDR chunk")
    width = struct.unpack(">I", data[16:20])[0]
    height = struct.unpack(">I", data[20:24])[0]
    bit_depth = data[24]
    color_type = data[25]
    compression = data[26]
    filter_method = data[27]
    interlace = data[28]
    return {
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "compression": compression,
        "filter_method": filter_method,
        "interlace": interlace,
    }


def _png_bits_per_pixel(color_type: int, bit_depth: int) -> int:
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type)
    if channels is None:
        raise ValueError(f"unsupported PNG color type: {color_type}")
    return channels * bit_depth


def _png_idat_payload(data: bytes) -> bytes:
    offset = len(PNG_SIGNATURE)
    payload = bytearray()
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        chunk_type = data[offset + 4 : offset + 8]
        chunk_data = data[offset + 8 : offset + 8 + length]
        if chunk_type == b"IDAT":
            payload.extend(chunk_data)
        offset += 12 + length
        if chunk_type == b"IEND":
            break
    return bytes(payload)


def register_stego_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def image_append_extract(file_path: str, output_path: str = "") -> Dict[str, object]:
        """Extract data appended after the logical end of a PNG/JPEG/GIF/BMP image."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            eof_offset = _image_eof_offset(path, data)
            if eof_offset is None:
                return err("unable to determine the logical end of the image")
            appended = data[eof_offset:]
            payload: Dict[str, object] = {
                "file_path": str(path),
                "eof_offset": eof_offset,
                "appended_bytes": len(appended),
                "has_appended_data": bool(appended),
            }
            if output_path and appended:
                target = Path(output_path).expanduser().resolve()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(appended)
                payload["output_path"] = str(target)
            payload["preview"] = _best_text_views(appended[:4096]) if appended else None
            return ok(payload)
        except Exception as exc:
            return err(f"image_append_extract failed: {exc}")

    @mcp.tool()
    def png_chunk_scan(file_path: str) -> Dict[str, object]:
        """Scan PNG chunks and validate their CRC values."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            if not data.startswith(PNG_SIGNATURE):
                return err("not a PNG file")

            chunks: list[dict[str, object]] = []
            offset = len(PNG_SIGNATURE)
            while offset + 12 <= len(data):
                length = struct.unpack(">I", data[offset : offset + 4])[0]
                chunk_type = data[offset + 4 : offset + 8]
                chunk_data_start = offset + 8
                chunk_data_end = chunk_data_start + length
                crc_end = chunk_data_end + 4
                if crc_end > len(data):
                    chunks.append({"offset": offset, "error": "truncated chunk"})
                    break
                stored_crc = struct.unpack(">I", data[chunk_data_end:crc_end])[0]
                computed_crc = zlib.crc32(data[offset + 4 : chunk_data_end]) & 0xFFFFFFFF
                name = chunk_type.decode("ascii", errors="replace")
                chunks.append(
                    {
                        "offset": offset,
                        "type": name,
                        "length": length,
                        "stored_crc": f"{stored_crc:08x}",
                        "computed_crc": f"{computed_crc:08x}",
                        "crc_valid": stored_crc == computed_crc,
                    }
                )
                offset = crc_end
                if chunk_type == b"IEND":
                    break
            return ok({"file_path": str(path), "chunk_count": len(chunks), "chunks": chunks})
        except Exception as exc:
            return err(f"png_chunk_scan failed: {exc}")

    @mcp.tool()
    def png_dimension_bruteforce(
        file_path: str,
        min_width: int = 1,
        max_width: int = 4096,
        max_results: int = 50,
        output_path: str = "",
    ) -> Dict[str, object]:
        """Bruteforce plausible PNG width/height pairs from IHDR and decompressed IDAT size."""
        try:
            dependency_error = _ensure_pillow("png_dimension_bruteforce")
            if dependency_error:
                return dependency_error
            validate_count(min_width, 1, 100000)
            validate_count(max_width, min_width, 100000)
            validate_count(max_results, 1, 1000)
            path = ensure_file(file_path)
            data = path.read_bytes()
            ihdr = _png_parse_ihdr(data)
            compressed = _png_idat_payload(data)
            if not compressed:
                return err("PNG does not contain any IDAT payload")
            raw = zlib.decompress(compressed)
            bits_per_pixel = _png_bits_per_pixel(ihdr["color_type"], ihdr["bit_depth"])
            candidates: list[dict[str, object]] = []
            for width in range(min_width, max_width + 1):
                row_bytes = 1 + ((width * bits_per_pixel + 7) // 8)
                if row_bytes <= 0 or len(raw) % row_bytes != 0:
                    continue
                height = len(raw) // row_bytes
                if height <= 0:
                    continue
                candidates.append({"width": width, "height": height, "row_bytes": row_bytes})
                if len(candidates) >= max_results:
                    break

            repaired_path = None
            if output_path and candidates:
                chosen = candidates[0]
                patched = bytearray(data)
                patched[16:20] = struct.pack(">I", int(chosen["width"]))
                patched[20:24] = struct.pack(">I", int(chosen["height"]))
                crc = zlib.crc32(bytes(patched[12:29])) & 0xFFFFFFFF
                patched[29:33] = struct.pack(">I", crc)
                target = Path(output_path).expanduser().resolve()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(bytes(patched))
                repaired_path = str(target)

            return ok(
                {
                    "file_path": str(path),
                    "current_ihdr": ihdr,
                    "raw_idat_size": len(raw),
                    "bits_per_pixel": bits_per_pixel,
                    "candidate_count": len(candidates),
                    "candidates": candidates,
                    "repaired_output_path": repaired_path,
                }
            )
        except Exception as exc:
            return err(f"png_dimension_bruteforce failed: {exc}")

    @mcp.tool()
    def image_channel_split(file_path: str, output_dir: str) -> Dict[str, object]:
        """Split an image into separate channel images for manual inspection."""
        try:
            dependency_error = _ensure_pillow("image_channel_split")
            if dependency_error:
                return dependency_error
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            outputs: list[str] = []
            with Image.open(path) as image:
                converted = image.convert("RGBA")
                for channel_name, channel_image in zip("RGBA", converted.split()):
                    out_path = target_dir / f"{path.stem}_{channel_name}.png"
                    channel_image.save(out_path)
                    outputs.append(str(out_path))
            return ok({"file_path": str(path), "output_dir": str(target_dir), "outputs": outputs})
        except Exception as exc:
            return err(f"image_channel_split failed: {exc}")

    @mcp.tool()
    def image_channel_swap(file_path: str, output_path: str, order: str = "BGR") -> Dict[str, object]:
        """Reorder image channels, for example RGB->BGR or RGBA->ARGB."""
        try:
            dependency_error = _ensure_pillow("image_channel_swap")
            if dependency_error:
                return dependency_error
            path = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            with Image.open(path) as image:
                converted = image.convert("RGBA")
                channels = dict(zip("RGBA", converted.split()))
                normalized_order = order.upper()
                if any(char not in channels for char in normalized_order):
                    return err("order may only contain channel letters from RGBA")
                merged = Image.merge("RGBA"[: len(normalized_order)], [channels[char] for char in normalized_order])
                merged.save(target)
            return ok({"file_path": str(path), "output_path": str(target), "order": normalized_order})
        except Exception as exc:
            return err(f"image_channel_swap failed: {exc}")

    @mcp.tool()
    def image_enhance(
        file_path: str,
        output_path: str,
        brightness: float = 1.0,
        contrast: float = 1.0,
        gamma: float = 1.0,
        invert: bool = False,
    ) -> Dict[str, object]:
        """Adjust brightness/contrast/gamma or invert colors for stego triage."""
        try:
            dependency_error = _ensure_pillow("image_enhance")
            if dependency_error:
                return dependency_error
            path = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            with Image.open(path) as image:
                converted = image.convert("RGBA")
                if brightness != 1.0:
                    converted = ImageEnhance.Brightness(converted).enhance(brightness)
                if contrast != 1.0:
                    converted = ImageEnhance.Contrast(converted).enhance(contrast)
                if gamma != 1.0:
                    lut = [min(255, max(0, int(((index / 255.0) ** (1.0 / gamma)) * 255))) for index in range(256)]
                    converted = converted.point(lut * len(converted.getbands()))
                if invert:
                    rgb = ImageOps.invert(converted.convert("RGB"))
                    alpha = converted.getchannel("A")
                    converted = Image.merge("RGBA", (*rgb.split(), alpha))
                converted.save(target)
            return ok({"file_path": str(path), "output_path": str(target), "brightness": brightness, "contrast": contrast, "gamma": gamma, "invert": invert})
        except Exception as exc:
            return err(f"image_enhance failed: {exc}")

    @mcp.tool()
    def image_bit_plane_export(
        file_path: str,
        output_dir: str,
        channels: str = "RGBA",
        bits: str = "0,1,2,3,4,5,6,7",
    ) -> Dict[str, object]:
        """Export arbitrary channel bit planes as black/white images."""
        try:
            dependency_error = _ensure_pillow("image_bit_plane_export")
            if dependency_error:
                return dependency_error
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            bit_values = sorted({int(value.strip()) for value in bits.split(",") if value.strip()})
            if any(bit < 0 or bit > 7 for bit in bit_values):
                return err("all bit values must be between 0 and 7")

            outputs: list[str] = []
            with Image.open(path) as image:
                converted = image.convert("RGBA")
                channel_map = dict(zip("RGBA", converted.split()))
                for channel_name in channels.upper():
                    if channel_name not in channel_map:
                        continue
                    channel_image = channel_map[channel_name]
                    for bit in bit_values:
                        plane = channel_image.point(lambda value, target_bit=bit: 255 if (value >> target_bit) & 1 else 0)
                        out_path = target_dir / f"{path.stem}_{channel_name}_bit{bit}.png"
                        plane.save(out_path)
                        outputs.append(str(out_path))
            return ok({"file_path": str(path), "output_dir": str(target_dir), "outputs": outputs})
        except Exception as exc:
            return err(f"image_bit_plane_export failed: {exc}")

    @mcp.tool()
    def image_histogram(file_path: str) -> Dict[str, object]:
        """Compute per-channel histograms and summary statistics for an image."""
        try:
            dependency_error = _ensure_pillow("image_histogram")
            if dependency_error:
                return dependency_error
            path = ensure_file(file_path)
            with Image.open(path) as image:
                converted = image.convert("RGBA")
                per_channel: dict[str, dict[str, object]] = {}
                for channel_name, channel_image in zip("RGBA", converted.split()):
                    hist = channel_image.histogram()
                    nonzero_bins = [index for index, count in enumerate(hist) if count]
                    total = sum(hist)
                    weighted = sum(index * count for index, count in enumerate(hist))
                    per_channel[channel_name] = {
                        "histogram": hist,
                        "min": min(nonzero_bins) if nonzero_bins else None,
                        "max": max(nonzero_bins) if nonzero_bins else None,
                        "mean": (weighted / total) if total else None,
                    }
            return ok({"file_path": str(path), "channels": per_channel})
        except Exception as exc:
            return err(f"image_histogram failed: {exc}")

    @mcp.tool()
    def gif_extract_frames(file_path: str, output_dir: str, frame_diff: bool = False) -> Dict[str, object]:
        """Extract GIF/APNG frames, with optional frame-to-frame difference images."""
        try:
            dependency_error = _ensure_pillow("gif_extract_frames")
            if dependency_error:
                return dependency_error
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            outputs: list[str] = []
            diff_outputs: list[str] = []
            previous = None
            with Image.open(path) as image:
                for index, frame in enumerate(ImageSequence.Iterator(image)):
                    current = frame.convert("RGBA")
                    out_path = target_dir / f"{path.stem}_frame_{index:04d}.png"
                    current.save(out_path)
                    outputs.append(str(out_path))
                    if frame_diff and previous is not None:
                        diff = Image.new("RGBA", current.size)
                        current_pixels = current.load()
                        previous_pixels = previous.load()
                        diff_pixels = diff.load()
                        for y in range(current.height):
                            for x in range(current.width):
                                left = current_pixels[x, y]
                                right = previous_pixels[x, y]
                                diff_pixels[x, y] = tuple(abs(a - b) for a, b in zip(left, right))
                        diff_path = target_dir / f"{path.stem}_diff_{index:04d}.png"
                        diff.save(diff_path)
                        diff_outputs.append(str(diff_path))
                    previous = current
            return ok({"file_path": str(path), "frame_count": len(outputs), "frames": outputs, "diffs": diff_outputs})
        except Exception as exc:
            return err(f"gif_extract_frames failed: {exc}")

    @mcp.tool()
    def gif_palette_analyze(file_path: str) -> Dict[str, object]:
        """Inspect the palette and per-frame palette usage of a GIF/APNG image."""
        try:
            dependency_error = _ensure_pillow("gif_palette_analyze")
            if dependency_error:
                return dependency_error
            path = ensure_file(file_path)
            frame_summaries: list[dict[str, object]] = []
            with Image.open(path) as image:
                for index, frame in enumerate(ImageSequence.Iterator(image)):
                    palette = frame.getpalette()
                    colors = frame.convert("P").getcolors(maxcolors=1_000_000) or []
                    top_colors = sorted(colors, key=lambda item: item[0], reverse=True)[:16]
                    frame_summaries.append(
                        {
                            "frame": index,
                            "mode": frame.mode,
                            "palette_entries": (len(palette) // 3) if palette else 0,
                            "unique_palette_indexes": len(colors),
                            "top_palette_indexes": [{"count": count, "index": color_index} for count, color_index in top_colors],
                        }
                    )
            return ok({"file_path": str(path), "frame_count": len(frame_summaries), "frames": frame_summaries})
        except Exception as exc:
            return err(f"gif_palette_analyze failed: {exc}")

    @mcp.tool()
    def image_pixel_decode(
        file_path: str,
        mode: Literal["rgb_bytes", "r_channel_bytes", "g_channel_bytes", "b_channel_bytes", "threshold_binary"] = "rgb_bytes",
        threshold: int = 127,
        max_bytes: int = 4096,
    ) -> Dict[str, object]:
        """Decode pixels as sequential bytes for simple pixel-encoding misc challenges."""
        try:
            dependency_error = _ensure_pillow("image_pixel_decode")
            if dependency_error:
                return dependency_error
            validate_count(max_bytes, 1, 1_000_000)
            path = ensure_file(file_path)
            with Image.open(path) as image:
                converted = image.convert("RGB")
                pixels = list(converted.getdata())
            payload = bytearray()
            if mode == "rgb_bytes":
                for red, green, blue in pixels:
                    payload.extend((red, green, blue))
                    if len(payload) >= max_bytes:
                        break
            elif mode == "r_channel_bytes":
                payload.extend(red for red, _, _ in pixels[:max_bytes])
            elif mode == "g_channel_bytes":
                payload.extend(green for _, green, _ in pixels[:max_bytes])
            elif mode == "b_channel_bytes":
                payload.extend(blue for _, _, blue in pixels[:max_bytes])
            else:
                bits = "".join("1" if ((red + green + blue) // 3) > threshold else "0" for red, green, blue in pixels)
                payload = bytearray(_pack_bits(bits)[:max_bytes])
            return ok({"file_path": str(path), "mode": mode, "decoded": _best_text_views(bytes(payload[:max_bytes]))})
        except Exception as exc:
            return err(f"image_pixel_decode failed: {exc}")

    @mcp.tool()
    def image_lsb_scan(
        file_path: str,
        max_bytes: int = 512,
        max_candidates: int = 20,
    ) -> Dict[str, object]:
        """Enumerate common channel/bit/direction combinations for LSB text recovery."""
        try:
            dependency_error = _ensure_pillow("image_lsb_scan")
            if dependency_error:
                return dependency_error
            validate_count(max_bytes, 1, 65_536)
            validate_count(max_candidates, 1, 100)
            path = ensure_file(file_path)
            with Image.open(path) as image:
                converted = image.convert("RGBA")
                pixel_rows = list(converted.getdata())
            channels = {"R": 0, "G": 1, "B": 2, "A": 3}
            candidates: list[dict[str, object]] = []
            orders = [("forward", pixel_rows), ("reverse", list(reversed(pixel_rows)))]
            channel_modes = [("R", [0]), ("G", [1]), ("B", [2]), ("A", [3]), ("RGB", [0, 1, 2]), ("RGBA", [0, 1, 2, 3])]
            for direction, ordered_pixels in orders:
                for mode_name, indexes in channel_modes:
                    for bit in range(3):
                        bits = []
                        for pixel in ordered_pixels:
                            for index in indexes:
                                bits.append("1" if ((pixel[index] >> bit) & 1) else "0")
                        data = _pack_bits("".join(bits))[:max_bytes]
                        preview = data.decode("utf-8", errors="replace")
                        candidates.append(
                            {
                                "direction": direction,
                                "channels": mode_name,
                                "bit": bit,
                                "score": round(_text_score(preview), 4),
                                "preview": preview[:400],
                                "hex": data[:64].hex(),
                            }
                        )
            candidates.sort(key=lambda item: float(item["score"]), reverse=True)
            return ok({"file_path": str(path), "candidate_count": len(candidates), "top_candidates": candidates[:max_candidates]})
        except Exception as exc:
            return err(f"image_lsb_scan failed: {exc}")

    @mcp.tool()
    def image_blind_watermark_dft(file_path: str, output_path: str) -> Dict[str, object]:
        """Export a centered DFT magnitude image for blind-watermark style frequency inspection."""
        try:
            dependency_error = _ensure_pillow("image_blind_watermark_dft")
            if dependency_error:
                return dependency_error
            if not HAS_NUMPY:
                return missing_dependency("image_blind_watermark_dft", "numpy", "Install `numpy` to generate DFT magnitude views.")
            path = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            with Image.open(path) as image:
                gray = image.convert("L")
                matrix = np.asarray(gray, dtype=np.float32)
            fft = np.fft.fftshift(np.fft.fft2(matrix))
            magnitude = np.log1p(np.abs(fft))
            magnitude -= magnitude.min()
            max_value = magnitude.max() or 1.0
            normalized = (magnitude / max_value * 255).astype(np.uint8)
            Image.fromarray(normalized, mode="L").save(target)
            return ok({"file_path": str(path), "output_path": str(target), "width": int(normalized.shape[1]), "height": int(normalized.shape[0])})
        except Exception as exc:
            return err(f"image_blind_watermark_dft failed: {exc}")

    @mcp.tool()
    def base64_padding_stego_extract(text: str) -> Dict[str, object]:
        """Extract hidden bits from Base64 padding slack bits across one or more Base64 tokens."""
        try:
            tokens = [token for token in re.split(r"[\s,;|]+", text.strip()) if token]
            bits: list[str] = []
            details: list[dict[str, object]] = []
            for token in tokens:
                cleaned = token.strip()
                try:
                    base64.b64decode(cleaned, validate=False)
                except Exception:
                    continue
                pad_count = len(cleaned) - len(cleaned.rstrip("="))
                core = cleaned.rstrip("=")
                hidden = ""
                if pad_count == 2 and len(core) >= 2:
                    index = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".find(core[1])
                    if index >= 0:
                        hidden = format(index & 0b1111, "04b")
                elif pad_count == 1 and len(core) >= 3:
                    index = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".find(core[2])
                    if index >= 0:
                        hidden = format(index & 0b0011, "02b")
                if hidden:
                    bits.extend(hidden)
                    details.append({"token": cleaned, "padding": pad_count, "hidden_bits": hidden})
            packed = _pack_bits("".join(bits))
            return ok({"token_count": len(tokens), "bit_length": len(bits), "details": details, "decoded": _best_text_views(packed)})
        except Exception as exc:
            return err(f"base64_padding_stego_extract failed: {exc}")

    @mcp.tool()
    def steghide_extract(file_path: str, password: str = "", output_dir: str = "") -> Dict[str, object]:
        """Extract steghide payloads from JPEG/BMP carriers when a local steghide binary is available."""
        try:
            if STEGHIDE_EXE is None:
                return err("steghide_extract requires a local steghide executable; current configured path is unavailable")
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve() if output_dir else path.parent / f"{path.stem}_steghide"
            target_dir.mkdir(parents=True, exist_ok=True)
            command = [STEGHIDE_EXE, "extract", "-sf", str(path), "-p", password, "-xf", str(target_dir / "payload.bin"), "-f"]
            completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, startupinfo=_startupinfo(), check=False)
            return ok({"command": command, "exit_code": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr, "output_dir": str(target_dir)})
        except Exception as exc:
            return err(f"steghide_extract failed: {exc}")

    @mcp.tool()
    def steghide_bruteforce(file_path: str, wordlist_path: str, output_dir: str = "", stop_after: int = 200000) -> Dict[str, object]:
        """Bruteforce steghide passwords with a wordlist when steghide is installed locally."""
        try:
            if STEGHIDE_EXE is None:
                return err("steghide_bruteforce requires a local steghide executable; current configured path is unavailable")
            validate_count(stop_after, 1, 5_000_000)
            path = ensure_file(file_path)
            wordlist = ensure_file(wordlist_path)
            target_dir = Path(output_dir).expanduser().resolve() if output_dir else path.parent / f"{path.stem}_steghide"
            target_dir.mkdir(parents=True, exist_ok=True)
            attempts = 0
            with wordlist.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    password = line.rstrip("\r\n")
                    attempts += 1
                    command = [STEGHIDE_EXE, "extract", "-sf", str(path), "-p", password, "-xf", str(target_dir / "payload.bin"), "-f"]
                    completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, startupinfo=_startupinfo(), check=False)
                    if completed.returncode == 0:
                        return ok({"file_path": str(path), "attempts": attempts, "password": password, "output_dir": str(target_dir), "stdout": completed.stdout, "stderr": completed.stderr})
                    if attempts >= stop_after:
                        break
            return ok({"file_path": str(path), "attempts": attempts, "password": None, "stopped_after_limit": attempts >= stop_after, "output_dir": str(target_dir)})
        except Exception as exc:
            return err(f"steghide_bruteforce failed: {exc}")

    @mcp.tool()
    def zero_width_extract(text: str) -> Dict[str, object]:
        """Extract zero-width character steganography using common 0/1 mappings."""
        try:
            bit_string = "".join(ZERO_WIDTH_BITS.get(char, "") for char in text if char in ZERO_WIDTH_BITS)
            data = _pack_bits(bit_string)
            return ok({"bit_length": len(bit_string), "decoded": _best_text_views(data)})
        except Exception as exc:
            return err(f"zero_width_extract failed: {exc}")

    @mcp.tool()
    def snow_whitespace_extract(text: str) -> Dict[str, object]:
        """Extract trailing space/tab stego similar to Snow line-ending encodings."""
        try:
            bits: list[str] = []
            for line in text.splitlines():
                trailer = re.search(r"([ \t]+)$", line)
                if not trailer:
                    continue
                bits.extend("0" if char == " " else "1" for char in trailer.group(1))
            data = _pack_bits("".join(bits))
            return ok({"bit_length": len(bits), "decoded": _best_text_views(data)})
        except Exception as exc:
            return err(f"snow_whitespace_extract failed: {exc}")

    @mcp.tool()
    def unicode_homoglyph_normalize(text: str) -> Dict[str, object]:
        """Normalize common Unicode homoglyphs back to ASCII lookalikes."""
        try:
            normalized = "".join(HOMOGLYPH_MAP.get(char, char) for char in text)
            changed = sum(1 for left, right in zip(text, normalized) if left != right)
            return ok({"changed_characters": changed, "normalized": normalized})
        except Exception as exc:
            return err(f"unicode_homoglyph_normalize failed: {exc}")
