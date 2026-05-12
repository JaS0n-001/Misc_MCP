from __future__ import annotations

import json
import math
import re
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Literal

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, ok


NATO_MAP = {
    "alfa": "A",
    "alpha": "A",
    "bravo": "B",
    "charlie": "C",
    "delta": "D",
    "echo": "E",
    "foxtrot": "F",
    "golf": "G",
    "hotel": "H",
    "india": "I",
    "juliett": "J",
    "juliet": "J",
    "kilo": "K",
    "lima": "L",
    "mike": "M",
    "november": "N",
    "oscar": "O",
    "papa": "P",
    "quebec": "Q",
    "romeo": "R",
    "sierra": "S",
    "tango": "T",
    "uniform": "U",
    "victor": "V",
    "whiskey": "W",
    "xray": "X",
    "x-ray": "X",
    "yankee": "Y",
    "zulu": "Z",
}
SEMAPHORE_MAP = {
    "1-2": "A",
    "1-3": "B",
    "1-4": "C",
    "1-5": "D",
    "1-6": "E",
    "1-7": "F",
    "1-8": "G",
    "2-3": "H",
    "2-4": "I",
    "2-5": "K",
    "2-6": "L",
    "2-7": "M",
    "2-8": "N",
    "3-4": "O",
    "3-5": "P",
    "3-6": "Q",
    "3-7": "R",
    "3-8": "S",
    "4-5": "T",
    "4-6": "U",
    "4-7": "V",
    "5-6": "W",
    "5-7": "X",
    "6-7": "Y",
    "7-8": "Z",
}
RESISTOR_COLORS = {
    "black": 0,
    "brown": 1,
    "red": 2,
    "orange": 3,
    "yellow": 4,
    "green": 5,
    "blue": 6,
    "violet": 7,
    "purple": 7,
    "gray": 8,
    "grey": 8,
    "white": 9,
}
LETTER_FREQUENCY = "etaoinshrdlcumwfgypbvkjxqz"


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "frequency_analysis": True,
        "nato_decode": True,
        "signal_flag_decode": True,
        "semaphore_decode": True,
        "color_code_decode": True,
        "coordinate_convert": True,
        "coordinate_reverse_geocode": True,
    }


def _normalize_tokens(text: str) -> List[str]:
    return [token for token in re.split(r"[\s,;/|]+", text.strip()) if token]


def _parse_dms(value: str) -> float:
    pattern = re.compile(
        r"^\s*([+-]?\d+(?:\.\d+)?)\D+(\d+(?:\.\d+)?)?\D*(\d+(?:\.\d+)?)?\D*([NSEW])?\s*$",
        re.IGNORECASE,
    )
    match = pattern.match(value)
    if not match:
        raise ValueError("unable to parse DMS value")
    degrees = float(match.group(1))
    minutes = float(match.group(2) or 0)
    seconds = float(match.group(3) or 0)
    hemisphere = (match.group(4) or "").upper()
    sign = -1 if hemisphere in {"S", "W"} or degrees < 0 else 1
    absolute = abs(degrees) + (minutes / 60.0) + (seconds / 3600.0)
    return sign * absolute


def _decimal_to_dms(value: float, axis: Literal["lat", "lon", "plain"] = "plain") -> str:
    hemisphere = ""
    absolute = abs(value)
    degrees = int(absolute)
    minutes_float = (absolute - degrees) * 60
    minutes = int(minutes_float)
    seconds = (minutes_float - minutes) * 60
    if axis == "lat":
        hemisphere = "N" if value >= 0 else "S"
    elif axis == "lon":
        hemisphere = "E" if value >= 0 else "W"
    sign = "-" if axis == "plain" and value < 0 else ""
    return f"{sign}{degrees}°{minutes:02d}'{seconds:06.3f}\"{hemisphere}"


def register_special_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def frequency_analysis(text: str, alphabet_only: bool = True) -> Dict[str, object]:
        """Run a simple frequency analysis over text to support substitution or classical-cipher solving."""
        try:
            source = re.sub(r"[^A-Za-z]", "", text) if alphabet_only else text
            if not source:
                return err("no characters available for analysis")
            counts: dict[str, int] = {}
            for char in source.lower():
                counts[char] = counts.get(char, 0) + 1
            ranked = sorted(counts.items(), key=lambda item: item[1], reverse=True)
            payload = [
                {
                    "char": char,
                    "count": count,
                    "ratio": round(count / len(source), 6),
                }
                for char, count in ranked
            ]
            likely_substitutions = [
                {"cipher_char": char, "likely_plain": LETTER_FREQUENCY[index] if index < len(LETTER_FREQUENCY) else None}
                for index, (char, _) in enumerate(ranked[: len(LETTER_FREQUENCY)])
            ]
            return ok({"length": len(source), "alphabet_only": alphabet_only, "frequencies": payload, "likely_substitutions": likely_substitutions})
        except Exception as exc:
            return err(f"frequency_analysis failed: {exc}")

    @mcp.tool()
    def nato_decode(text: str) -> Dict[str, object]:
        """Decode NATO phonetic alphabet words such as Alfa Bravo Charlie."""
        try:
            tokens = _normalize_tokens(text.lower())
            decoded = "".join(NATO_MAP.get(token, "?") for token in tokens)
            unknown = [token for token in tokens if token not in NATO_MAP]
            return ok({"token_count": len(tokens), "decoded": decoded, "unknown_tokens": unknown})
        except Exception as exc:
            return err(f"nato_decode failed: {exc}")

    @mcp.tool()
    def signal_flag_decode(text: str) -> Dict[str, object]:
        """Decode maritime signal-flag style tokens using NATO/ICAO names or single flag letters."""
        try:
            tokens = _normalize_tokens(text.lower())
            decoded_chars: list[str] = []
            unknown: list[str] = []
            for token in tokens:
                if token in NATO_MAP:
                    decoded_chars.append(NATO_MAP[token])
                elif len(token) == 1 and token.isalpha():
                    decoded_chars.append(token.upper())
                else:
                    decoded_chars.append("?")
                    unknown.append(token)
            return ok({"decoded": "".join(decoded_chars), "unknown_tokens": unknown})
        except Exception as exc:
            return err(f"signal_flag_decode failed: {exc}")

    @mcp.tool()
    def semaphore_decode(text: str) -> Dict[str, object]:
        """Decode semaphore pairs like 1-2 1-3 3-4 into letters."""
        try:
            tokens = _normalize_tokens(text.lower().replace("/", "-"))
            normalized = []
            unknown = []
            for token in tokens:
                parts = [part for part in re.split(r"[-_:]", token) if part]
                if len(parts) != 2:
                    normalized.append("?")
                    unknown.append(token)
                    continue
                ordered = "-".join(sorted(parts, key=int))
                normalized.append(SEMAPHORE_MAP.get(ordered, "?"))
                if ordered not in SEMAPHORE_MAP:
                    unknown.append(token)
            return ok({"decoded": "".join(normalized), "unknown_tokens": unknown})
        except Exception as exc:
            return err(f"semaphore_decode failed: {exc}")

    @mcp.tool()
    def color_code_decode(
        value: str,
        mode: Literal["hex_ascii", "rgb_ascii", "resistor"] = "hex_ascii",
    ) -> Dict[str, object]:
        """Decode HEX/RGB-to-ASCII values or resistor color bands."""
        try:
            if mode == "hex_ascii":
                cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
                if len(cleaned) % 2 == 1:
                    cleaned = "0" + cleaned
                data = bytes.fromhex(cleaned)
                return ok({"mode": mode, "decoded": data.decode("utf-8", errors="replace"), "hex": data.hex()})

            if mode == "rgb_ascii":
                numbers = [int(token) for token in re.findall(r"\d+", value)]
                if any(number < 0 or number > 255 for number in numbers):
                    return err("RGB values must be between 0 and 255")
                data = bytes(numbers)
                return ok({"mode": mode, "decoded": data.decode("utf-8", errors="replace"), "hex": data.hex()})

            tokens = _normalize_tokens(value.lower())
            if len(tokens) < 3:
                return err("resistor mode expects at least 3 color bands")
            digits = [RESISTOR_COLORS.get(tokens[0]), RESISTOR_COLORS.get(tokens[1])]
            multiplier = RESISTOR_COLORS.get(tokens[2])
            if any(item is None for item in digits) or multiplier is None:
                return err("unknown resistor color in input")
            ohms = int(f"{digits[0]}{digits[1]}") * (10 ** multiplier)
            pretty = f"{ohms} ohm"
            if ohms >= 1_000_000:
                pretty = f"{ohms / 1_000_000:.3f} Mohm"
            elif ohms >= 1_000:
                pretty = f"{ohms / 1_000:.3f} Kohm"
            return ok({"mode": mode, "ohms": ohms, "pretty": pretty})
        except Exception as exc:
            return err(f"color_code_decode failed: {exc}")

    @mcp.tool()
    def coordinate_convert(
        value: str,
        mode: Literal["auto", "dms_to_decimal", "decimal_to_dms"] = "auto",
        axis: Literal["lat", "lon", "plain"] = "plain",
    ) -> Dict[str, object]:
        """Convert GPS coordinates between DMS and decimal degrees."""
        try:
            if mode == "decimal_to_dms":
                decimal_value = float(value)
                dms = _decimal_to_dms(decimal_value, axis)
                return ok({"mode": mode, "decimal": decimal_value, "dms": dms})

            if mode == "auto":
                if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", value.strip()):
                    decimal_value = float(value)
                    return ok({"mode": "decimal_to_dms", "decimal": decimal_value, "dms": _decimal_to_dms(decimal_value, axis)})
                decimal_value = _parse_dms(value)
                return ok({"mode": "dms_to_decimal", "decimal": decimal_value, "dms": _decimal_to_dms(decimal_value, axis)})

            decimal_value = _parse_dms(value)
            return ok({"mode": mode, "decimal": decimal_value, "dms": _decimal_to_dms(decimal_value, axis)})
        except Exception as exc:
            return err(f"coordinate_convert failed: {exc}")

    @mcp.tool()
    def coordinate_reverse_geocode(latitude: float, longitude: float, timeout_seconds: int = 15) -> Dict[str, object]:
        """Reverse geocode coordinates and return city/location hints useful for coordinate-based misc challenges."""
        try:
            if timeout_seconds < 1 or timeout_seconds > 120:
                return err("timeout_seconds must be between 1 and 120")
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
                headers={"User-Agent": "misc-mcp/1.16.0"},
            )
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8", errors="replace"))
            address = payload.get("address", {}) if isinstance(payload, dict) else {}
            city = address.get("city") or address.get("town") or address.get("village") or address.get("county")
            return ok(
                {
                    "latitude": latitude,
                    "longitude": longitude,
                    "display_name": payload.get("display_name"),
                    "city": city,
                    "state": address.get("state"),
                    "country": address.get("country"),
                    "first_letter_hint": city[:1].upper() if isinstance(city, str) and city else None,
                    "raw": payload,
                }
            )
        except Exception as exc:
            return err(f"coordinate_reverse_geocode failed: {exc}")
