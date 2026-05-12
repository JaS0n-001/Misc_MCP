from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Dict, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, missing_dependency, ok


def _discover_existing_path(candidates: list[str]) -> Optional[Path]:
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.exists():
            return path.resolve()
    return None


_ZBAR_DLL_DIR = _discover_existing_path(
    [
        os.getenv("MISC_MCP_ZBAR_DLL_DIR", ""),
        r"E:\ctftool\autopsy\gstreamer\1.0\x86_64\bin",
    ]
)
_ZBAR_DLL_HANDLE = None
if _ZBAR_DLL_DIR is not None:
    os.environ["PATH"] = str(_ZBAR_DLL_DIR) + os.pathsep + os.environ.get("PATH", "")
    if hasattr(os, "add_dll_directory"):
        try:
            _ZBAR_DLL_HANDLE = os.add_dll_directory(str(_ZBAR_DLL_DIR))
        except OSError:
            _ZBAR_DLL_HANDLE = None


try:
    from PIL import ExifTags, Image, ImageStat

    HAS_PIL = True
except Exception:
    ExifTags = None  # type: ignore[assignment]
    Image = None  # type: ignore[assignment]
    ImageStat = None  # type: ignore[assignment]
    HAS_PIL = False

try:
    import qrcode

    HAS_QRCODE = True
except Exception:
    qrcode = None  # type: ignore[assignment]
    HAS_QRCODE = False

try:
    from pyzbar.pyzbar import decode as zbar_decode

    HAS_PYZBAR = True
except Exception:
    zbar_decode = None  # type: ignore[assignment]
    HAS_PYZBAR = False

_TESSERACT_CMD = _discover_existing_path(
    [
        os.getenv("MISC_MCP_TESSERACT_CMD", ""),
        r"E:\ctftool\autopsy\Tesseract-OCR\tesseract.exe",
    ]
)

try:
    import pytesseract

    HAS_TESSERACT = True
    if _TESSERACT_CMD is not None:
        pytesseract.pytesseract.tesseract_cmd = str(_TESSERACT_CMD)
except Exception:
    pytesseract = None  # type: ignore[assignment]
    HAS_TESSERACT = False

try:
    import cv2
    import numpy as np

    HAS_CV2 = True
except Exception:
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]
    HAS_CV2 = False


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "pillow": HAS_PIL,
        "qrcode": HAS_QRCODE,
        "pyzbar": HAS_PYZBAR,
        "zbar_runtime": _ZBAR_DLL_DIR is not None,
        "pytesseract": HAS_TESSERACT,
        "tesseract_binary": _TESSERACT_CMD is not None,
        "opencv_numpy": HAS_CV2,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "image_info": HAS_PIL,
        "image_basic_analyze": HAS_PIL,
        "image_tools": HAS_PIL,
        "qr_generate": HAS_QRCODE,
        "qr_scan": HAS_PIL and (HAS_PYZBAR or HAS_CV2),
        "image_ocr": HAS_PIL and HAS_TESSERACT and _TESSERACT_CMD is not None,
        "sharpness_detection": HAS_PIL and HAS_CV2,
        "image_resize": HAS_PIL,
        "image_convert": HAS_PIL,
    }


def _points_to_rect(points: list[list[float]]) -> Dict[str, int]:
    xs = [point[0] for point in points]
    ys = [point[1] for point in points]
    left = int(min(xs))
    top = int(min(ys))
    right = int(max(xs))
    bottom = int(max(ys))
    return {
        "left": left,
        "top": top,
        "width": right - left,
        "height": bottom - top,
    }


def _scan_with_opencv(path: Path) -> list[Dict[str, object]]:
    if not HAS_CV2:
        return []

    image_array = cv2.imdecode(np.fromfile(str(path), dtype=np.uint8), cv2.IMREAD_COLOR)
    if image_array is None:
        return []

    detector = cv2.QRCodeDetector()
    results: list[Dict[str, object]] = []

    try:
        ok_multi, decoded_info, points, _ = detector.detectAndDecodeMulti(image_array)
        if ok_multi and points is not None:
            for index, decoded in enumerate(decoded_info):
                if not decoded:
                    continue
                point_list = points[index].tolist()
                results.append(
                    {
                        "type": "QRCODE",
                        "engine": "opencv",
                        "data": decoded,
                        "rect": _points_to_rect(point_list),
                        "points": point_list,
                    }
                )
    except Exception:
        pass

    if results:
        return results

    try:
        decoded, points, _ = detector.detectAndDecode(image_array)
        if decoded and points is not None:
            point_list = points.tolist()
            if point_list and isinstance(point_list[0][0], list):
                point_list = point_list[0]
            results.append(
                {
                    "type": "QRCODE",
                    "engine": "opencv",
                    "data": decoded,
                    "rect": _points_to_rect(point_list),
                    "points": point_list,
                }
            )
    except Exception:
        pass

    return results


def _normalize_save_format(value: Optional[str], target: Path, image: "Image.Image") -> Optional[str]:
    candidate = value or (target.suffix.lstrip(".").upper() if target.suffix else image.format)
    if candidate is None:
        return None
    if candidate.upper() == "JPG":
        return "JPEG"
    return candidate.upper()


def _prepare_image_for_save(image: "Image.Image", save_format: Optional[str]) -> "Image.Image":
    if save_format in {"JPEG"} and image.mode in {"RGBA", "LA", "P"}:
        return image.convert("RGB")
    return image


def register_image_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def image_info(file_path: str) -> Dict[str, object]:
        """Read basic metadata and EXIF information from an image."""
        try:
            if not HAS_PIL:
                return missing_dependency("image_info", "Pillow", "Install `Pillow` to enable image tools.")

            path = ensure_file(file_path)
            with Image.open(path) as image:
                exif_data: Dict[str, str] = {}
                raw_exif = image.getexif()
                if raw_exif:
                    for key, value in raw_exif.items():
                        tag = ExifTags.TAGS.get(key, str(key))
                        exif_data[str(tag)] = str(value)

                return ok(
                    {
                        "file_path": str(path),
                        "size": path.stat().st_size,
                        "format": image.format,
                        "mode": image.mode,
                        "width": image.width,
                        "height": image.height,
                        "exif": exif_data,
                    }
                )
        except Exception as exc:
            return err(f"image_info failed: {exc}")

    @mcp.tool()
    def qr_generate(
        text: str,
        output_path: str = "output_qr.png",
        box_size: int = 10,
        border: int = 4,
    ) -> Dict[str, object]:
        """Generate a QR code image from text."""
        try:
            if not HAS_QRCODE:
                return missing_dependency("qr_generate", "qrcode", "Install `qrcode` to enable this tool.")

            path = Path(output_path).expanduser().resolve()
            path.parent.mkdir(parents=True, exist_ok=True)

            qr = qrcode.QRCode(
                version=None,
                error_correction=qrcode.constants.ERROR_CORRECT_M,
                box_size=box_size,
                border=border,
            )
            qr.add_data(text)
            qr.make(fit=True)
            image = qr.make_image(fill_color="black", back_color="white")
            image.save(path)

            return ok({"text": text, "output_path": str(path)})
        except Exception as exc:
            return err(f"qr_generate failed: {exc}")

    @mcp.tool()
    def qr_scan(file_path: str) -> Dict[str, object]:
        """Scan QR codes or barcodes from an image using pyzbar or OpenCV."""
        try:
            if not HAS_PIL:
                return missing_dependency("qr_scan", "Pillow", "Install `Pillow` to read image files.")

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

            if not payload:
                return ok({"count": 0, "results": [], "engine": None})

            engines = sorted({str(item.get("engine")) for item in payload})
            return ok({"count": len(payload), "engine": engines, "results": payload})
        except Exception as exc:
            return err(f"qr_scan failed: {exc}")

    @mcp.tool()
    def image_ocr(
        file_path: str,
        lang: str = "eng",
    ) -> Dict[str, object]:
        """Extract text from an image using Tesseract OCR."""
        try:
            if not HAS_PIL:
                return missing_dependency("image_ocr", "Pillow", "Install `Pillow` to read image files.")
            if not HAS_TESSERACT:
                return missing_dependency(
                    "image_ocr",
                    "pytesseract",
                    "Install `pytesseract` to enable OCR support.",
                )
            if _TESSERACT_CMD is None:
                return missing_dependency(
                    "image_ocr",
                    "tesseract",
                    "Set `MISC_MCP_TESSERACT_CMD` or install a Tesseract executable.",
                )

            path = ensure_file(file_path)
            with Image.open(path) as image:
                text = pytesseract.image_to_string(image, lang=lang)
            return ok({"file_path": str(path), "lang": lang, "tesseract_cmd": str(_TESSERACT_CMD), "text": text})
        except Exception as exc:
            return err(f"image_ocr failed: {exc}")

    @mcp.tool()
    def image_basic_analyze(
        file_path: str,
        top_colors: int = 5,
    ) -> Dict[str, object]:
        """Analyze image dimensions, brightness, colors, and sharpness."""
        try:
            if not HAS_PIL:
                return missing_dependency(
                    "image_basic_analyze",
                    "Pillow",
                    "Install `Pillow` to enable image tools.",
                )

            path = ensure_file(file_path)
            with Image.open(path) as image:
                rgb = image.convert("RGB")
                gray = image.convert("L")
                brightness = ImageStat.Stat(gray).mean[0]

                reduced = rgb.resize((min(128, rgb.width), min(128, rgb.height)))
                pixels = list(reduced.getdata())
                color_counter = Counter(pixels)
                dominant_colors = [
                    {"rgb": list(color), "count": count}
                    for color, count in color_counter.most_common(max(1, top_colors))
                ]

                sample = pixels[: min(500, len(pixels))]
                is_grayscale_like = all(red == green == blue for red, green, blue in sample)

                result: Dict[str, object] = {
                    "file_path": str(path),
                    "width": rgb.width,
                    "height": rgb.height,
                    "avg_brightness": brightness,
                    "is_grayscale_like": is_grayscale_like,
                    "dominant_colors": dominant_colors,
                }

            if HAS_CV2:
                image_array = cv2.imdecode(np.fromfile(str(path), dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
                if image_array is not None:
                    sharpness = float(cv2.Laplacian(image_array, cv2.CV_64F).var())
                    result["sharpness_score"] = sharpness
                    if sharpness < 50:
                        result["sharpness_level"] = "blurry"
                    elif sharpness < 150:
                        result["sharpness_level"] = "normal"
                    else:
                        result["sharpness_level"] = "sharp"
                else:
                    result["sharpness_score"] = None
                    result["sharpness_level"] = "opencv_decode_failed"
            else:
                result["sharpness_score"] = None
                result["sharpness_level"] = "opencv_not_available"

            return ok(result)
        except Exception as exc:
            return err(f"image_basic_analyze failed: {exc}")

    @mcp.tool()
    def image_resize(
        file_path: str,
        output_path: str,
        width: Optional[int] = None,
        height: Optional[int] = None,
        keep_aspect_ratio: bool = True,
    ) -> Dict[str, object]:
        """Resize an image and save it to a new file."""
        try:
            if not HAS_PIL:
                return missing_dependency("image_resize", "Pillow", "Install `Pillow` to enable image tools.")
            if width is None and height is None:
                return err("width or height must be provided")

            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)

            with Image.open(source) as image:
                original_width, original_height = image.size
                if keep_aspect_ratio:
                    if width is not None and height is not None:
                        resized = image.copy()
                        resized.thumbnail((width, height), Image.Resampling.LANCZOS)
                    elif width is not None:
                        new_height = max(1, round(original_height * (width / original_width)))
                        resized = image.resize((width, new_height), Image.Resampling.LANCZOS)
                    else:
                        new_width = max(1, round(original_width * (height / original_height)))
                        resized = image.resize((new_width, height), Image.Resampling.LANCZOS)
                else:
                    target_width = width or original_width
                    target_height = height or original_height
                    resized = image.resize((target_width, target_height), Image.Resampling.LANCZOS)

                save_format = _normalize_save_format(None, target, image)
                prepared = _prepare_image_for_save(resized, save_format)
                prepared.save(target, format=save_format)

            return ok(
                {
                    "file_path": str(source),
                    "output_path": str(target),
                    "width": prepared.width,
                    "height": prepared.height,
                    "output_format": save_format,
                }
            )
        except Exception as exc:
            return err(f"image_resize failed: {exc}")

    @mcp.tool()
    def image_convert(
        file_path: str,
        output_path: str,
        image_mode: Optional[str] = None,
        output_format: Optional[str] = None,
    ) -> Dict[str, object]:
        """Convert an image to another mode or file format."""
        try:
            if not HAS_PIL:
                return missing_dependency("image_convert", "Pillow", "Install `Pillow` to enable image tools.")

            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)

            with Image.open(source) as image:
                converted = image.convert(image_mode) if image_mode else image.copy()
                save_format = _normalize_save_format(output_format, target, image)
                prepared = _prepare_image_for_save(converted, save_format)
                prepared.save(target, format=save_format)

            return ok(
                {
                    "file_path": str(source),
                    "output_path": str(target),
                    "image_mode": image_mode or prepared.mode,
                    "output_format": save_format,
                }
            )
        except Exception as exc:
            return err(f"image_convert failed: {exc}")
