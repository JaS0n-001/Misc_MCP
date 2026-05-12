from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, ok, validate_count


MORSE_TABLE = {
    "A": ".-",
    "B": "-...",
    "C": "-.-.",
    "D": "-..",
    "E": ".",
    "F": "..-.",
    "G": "--.",
    "H": "....",
    "I": "..",
    "J": ".---",
    "K": "-.-",
    "L": ".-..",
    "M": "--",
    "N": "-.",
    "O": "---",
    "P": ".--.",
    "Q": "--.-",
    "R": ".-.",
    "S": "...",
    "T": "-",
    "U": "..-",
    "V": "...-",
    "W": ".--",
    "X": "-..-",
    "Y": "-.--",
    "Z": "--..",
    "0": "-----",
    "1": ".----",
    "2": "..---",
    "3": "...--",
    "4": "....-",
    "5": ".....",
    "6": "-....",
    "7": "--...",
    "8": "---..",
    "9": "----.",
    ".": ".-.-.-",
    ",": "--..--",
    "?": "..--..",
    "!": "-.-.--",
    "/": "-..-.",
    "-": "-....-",
    "_": "..--.-",
    "(": "-.--.",
    ")": "-.--.-",
    ":": "---...",
    ";": "-.-.-.",
    "=": "-...-",
    "+": ".-.-.",
    "@": ".--.-.",
    "'": ".----.",
}
MORSE_REVERSE = {value: key for key, value in MORSE_TABLE.items()}

BRAILLE_UNICODE_MAP = {
    "⠁": "a",
    "⠃": "b",
    "⠉": "c",
    "⠙": "d",
    "⠑": "e",
    "⠋": "f",
    "⠛": "g",
    "⠓": "h",
    "⠊": "i",
    "⠚": "j",
    "⠅": "k",
    "⠇": "l",
    "⠍": "m",
    "⠝": "n",
    "⠕": "o",
    "⠏": "p",
    "⠟": "q",
    "⠗": "r",
    "⠎": "s",
    "⠞": "t",
    "⠥": "u",
    "⠧": "v",
    "⠺": "w",
    "⠭": "x",
    "⠽": "y",
    "⠵": "z",
    "⠂": ",",
    "⠆": ";",
    "⠒": ":",
    "⠲": ".",
    "⠢": "?",
    "⠖": "!",
    "⠤": "-",
    "⠌": "/",
    "⠄": "'",
}
BRAILLE_NUMBER_SIGN = "⠼"
BRAILLE_CAPITAL_SIGN = "⠠"
BRAILLE_DIGITS = {
    "⠁": "1",
    "⠃": "2",
    "⠉": "3",
    "⠙": "4",
    "⠑": "5",
    "⠋": "6",
    "⠛": "7",
    "⠓": "8",
    "⠊": "9",
    "⠚": "0",
}

ENGLISH_FREQUENCY = "etaoinshrdlcumwfgypbvkjxqz"
POLYBIUS_GRID = [
    ["a", "b", "c", "d", "e"],
    ["f", "g", "h", "i", "k"],
    ["l", "m", "n", "o", "p"],
    ["q", "r", "s", "t", "u"],
    ["v", "w", "x", "y", "z"],
]
PHONE_KEYPAD = {
    "2": "abc",
    "3": "def",
    "4": "ghi",
    "5": "jkl",
    "6": "mno",
    "7": "pqrs",
    "8": "tuv",
    "9": "wxyz",
    "0": " ",
}
QWERTY_COORDS = {
    "11": "q",
    "12": "w",
    "13": "e",
    "14": "r",
    "15": "t",
    "16": "y",
    "17": "u",
    "18": "i",
    "19": "o",
    "1a": "p",
    "21": "a",
    "22": "s",
    "23": "d",
    "24": "f",
    "25": "g",
    "26": "h",
    "27": "j",
    "28": "k",
    "29": "l",
    "31": "z",
    "32": "x",
    "33": "c",
    "34": "v",
    "35": "b",
    "36": "n",
    "37": "m",
}


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "morse_encode": True,
        "morse_decode": True,
        "braille_decode": True,
        "vigenere_encrypt": True,
        "vigenere_decrypt": True,
        "rail_fence_decrypt": True,
        "rail_fence_bruteforce": True,
        "affine_decrypt": True,
        "affine_bruteforce": True,
        "polybius_decode": True,
        "tap_code_decode": True,
        "phone_keyboard_decode": True,
        "keyboard_coord_decode": True,
        "bacon_decode": True,
        "bacon_decode_by_case": True,
        "flag_search": True,
        "numbers_to_text": True,
        "text_to_numbers": True,
        "haversine_distance": True,
    }


def _english_score(value: str) -> float:
    lowered = value.lower()
    letters = re.findall(r"[a-z]", lowered)
    if not letters:
        return 0.0

    common_bonus = 0.0
    for token in ("the", "flag", "ctf", "key", "http", "this", "that", "you", "and"):
        common_bonus += lowered.count(token) * 4.0

    freq_bonus = 0.0
    for index, char in enumerate(ENGLISH_FREQUENCY):
        freq_bonus += lowered.count(char) * ((len(ENGLISH_FREQUENCY) - index) / 10.0)

    printable_ratio = sum(char.isprintable() for char in value) / max(1, len(value))
    return common_bonus + freq_bonus + printable_ratio * 10.0


def _vigenere_shift(char: str, key_char: str, decrypt: bool) -> str:
    if not char.isalpha():
        return char
    base = ord("A") if char.isupper() else ord("a")
    key_offset = ord(key_char.lower()) - ord("a")
    char_offset = ord(char) - base
    shifted = (char_offset - key_offset) if decrypt else (char_offset + key_offset)
    return chr(base + (shifted % 26))


def _vigenere_apply(text: str, key: str, decrypt: bool) -> str:
    cleaned_key = "".join(char for char in key if char.isalpha())
    if not cleaned_key:
        raise ValueError("key must contain at least one alphabetic character")

    output: list[str] = []
    key_index = 0
    for char in text:
        if char.isalpha():
            output.append(_vigenere_shift(char, cleaned_key[key_index % len(cleaned_key)], decrypt))
            key_index += 1
        else:
            output.append(char)
    return "".join(output)


def _rail_fence_decrypt(text: str, rails: int) -> str:
    if rails <= 1 or rails >= len(text):
        return text

    pattern: list[int] = []
    rail = 0
    direction = 1
    for _ in text:
        pattern.append(rail)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction

    counts = [pattern.count(index) for index in range(rails)]
    slices: list[list[str]] = []
    cursor = 0
    for count in counts:
        slices.append(list(text[cursor : cursor + count]))
        cursor += count

    positions = [0] * rails
    output: list[str] = []
    for rail_index in pattern:
        output.append(slices[rail_index][positions[rail_index]])
        positions[rail_index] += 1
    return "".join(output)


def _mod_inverse(a: int, m: int) -> Optional[int]:
    for value in range(1, m):
        if (a * value) % m == 1:
            return value
    return None


def _affine_decrypt(ciphertext: str, a: int, b: int) -> str:
    inverse = _mod_inverse(a, 26)
    if inverse is None:
        raise ValueError("`a` must be coprime with 26")

    output: list[str] = []
    for char in ciphertext:
        if not char.isalpha():
            output.append(char)
            continue
        base = ord("A") if char.isupper() else ord("a")
        offset = ord(char) - base
        output.append(chr(base + ((inverse * (offset - b)) % 26)))
    return "".join(output)


def _decode_bacon(value: str) -> str:
    cleaned = re.sub(r"[^ABab]", "", value)
    if len(cleaned) % 5 != 0:
        raise ValueError("bacon text must contain a multiple of 5 A/B symbols")
    output: list[str] = []
    for index in range(0, len(cleaned), 5):
        chunk = cleaned[index : index + 5].lower().replace("a", "0").replace("b", "1")
        output.append(chr(ord("A") + int(chunk, 2)))
    return "".join(output)


def register_classical_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def morse_encode(text: str, dot: str = ".", dash: str = "-", separator: str = " ") -> Dict[str, Any]:
        """Encode text as Morse code."""
        try:
            words: list[str] = []
            for word in text.upper().split():
                encoded_chars: list[str] = []
                for char in word:
                    code = MORSE_TABLE.get(char)
                    if code is None:
                        continue
                    encoded_chars.append(code.replace(".", dot).replace("-", dash))
                words.append(separator.join(encoded_chars))
            return ok({"result": " / ".join(words)})
        except Exception as exc:
            return err(f"morse_encode failed: {exc}")

    @mcp.tool()
    def morse_decode(code: str, dot: str = ".", dash: str = "-") -> Dict[str, Any]:
        """Decode Morse code text."""
        try:
            normalized = code.replace(dot, ".").replace(dash, "-")
            words: list[str] = []
            for word in re.split(r"\s*/\s*|\s{2,}", normalized.strip()):
                decoded_chars = [MORSE_REVERSE.get(part, "?") for part in word.split() if part]
                words.append("".join(decoded_chars))
            return ok({"result": " ".join(words)})
        except Exception as exc:
            return err(f"morse_decode failed: {exc}")

    @mcp.tool()
    def braille_decode(text: str) -> Dict[str, Any]:
        """Decode Unicode Braille cells into plain text."""
        try:
            number_mode = False
            capital_mode = False
            output: list[str] = []
            for char in text:
                if char == BRAILLE_NUMBER_SIGN:
                    number_mode = True
                    continue
                if char == BRAILLE_CAPITAL_SIGN:
                    capital_mode = True
                    continue
                if char.isspace():
                    number_mode = False
                    capital_mode = False
                    output.append(char)
                    continue

                decoded = BRAILLE_DIGITS.get(char) if number_mode else None
                if decoded is None:
                    decoded = BRAILLE_UNICODE_MAP.get(char, "?")
                    number_mode = False

                if capital_mode and decoded.isalpha():
                    decoded = decoded.upper()
                capital_mode = False
                output.append(decoded)
            return ok({"result": "".join(output)})
        except Exception as exc:
            return err(f"braille_decode failed: {exc}")

    @mcp.tool()
    def vigenere_encrypt(plaintext: str, key: str) -> Dict[str, Any]:
        """Encrypt plaintext with the Vigenere cipher."""
        try:
            return ok({"result": _vigenere_apply(plaintext, key, decrypt=False)})
        except Exception as exc:
            return err(f"vigenere_encrypt failed: {exc}")

    @mcp.tool()
    def vigenere_decrypt(ciphertext: str, key: str) -> Dict[str, Any]:
        """Decrypt Vigenere ciphertext with a known key."""
        try:
            return ok({"result": _vigenere_apply(ciphertext, key, decrypt=True)})
        except Exception as exc:
            return err(f"vigenere_decrypt failed: {exc}")

    @mcp.tool()
    def rail_fence_decrypt(ciphertext: str, rails: int = 3) -> Dict[str, Any]:
        """Decrypt Rail Fence ciphertext with a known rail count."""
        try:
            validate_count(rails, 2, max(2, len(ciphertext)))
            return ok({"rails": rails, "result": _rail_fence_decrypt(ciphertext, rails)})
        except Exception as exc:
            return err(f"rail_fence_decrypt failed: {exc}")

    @mcp.tool()
    def rail_fence_bruteforce(ciphertext: str, max_rails: int = 10) -> Dict[str, Any]:
        """Bruteforce Rail Fence decryptions across multiple rail counts."""
        try:
            validate_count(max_rails, 2, 50)
            candidates = []
            for rails in range(2, min(max_rails, len(ciphertext)) + 1):
                decoded = _rail_fence_decrypt(ciphertext, rails)
                candidates.append({"rails": rails, "result": decoded, "score": _english_score(decoded)})
            candidates.sort(key=lambda item: item["score"], reverse=True)
            return ok({"count": len(candidates), "candidates": candidates[:20]})
        except Exception as exc:
            return err(f"rail_fence_bruteforce failed: {exc}")

    @mcp.tool()
    def affine_decrypt(ciphertext: str, a: int = 5, b: int = 8) -> Dict[str, Any]:
        """Decrypt an Affine cipher with known parameters."""
        try:
            return ok({"a": a, "b": b, "result": _affine_decrypt(ciphertext, a, b)})
        except Exception as exc:
            return err(f"affine_decrypt failed: {exc}")

    @mcp.tool()
    def affine_bruteforce(ciphertext: str) -> Dict[str, Any]:
        """Bruteforce likely Affine cipher keys and return the best candidates."""
        try:
            candidates = []
            for a in range(1, 26):
                if math.gcd(a, 26) != 1:
                    continue
                for b in range(26):
                    decoded = _affine_decrypt(ciphertext, a, b)
                    candidates.append({"a": a, "b": b, "result": decoded, "score": _english_score(decoded)})
            candidates.sort(key=lambda item: item["score"], reverse=True)
            return ok({"count": len(candidates), "candidates": candidates[:20]})
        except Exception as exc:
            return err(f"affine_bruteforce failed: {exc}")

    @mcp.tool()
    def polybius_decode(code: str, merge_ij: bool = True) -> Dict[str, Any]:
        """Decode 11-55 Polybius square coordinates."""
        try:
            pairs = re.findall(r"[1-5][1-5]", code)
            output: list[str] = []
            for pair in pairs:
                row = int(pair[0]) - 1
                col = int(pair[1]) - 1
                char = POLYBIUS_GRID[row][col]
                if not merge_ij and char == "i":
                    char = "[i/j]"
                output.append(char)
            return ok({"result": "".join(output), "pairs": pairs})
        except Exception as exc:
            return err(f"polybius_decode failed: {exc}")

    @mcp.tool()
    def tap_code_decode(code: str) -> Dict[str, Any]:
        """Decode tap code pairs such as 11 24 33."""
        try:
            pairs = re.findall(r"[1-5][1-5]", code)
            output = []
            for pair in pairs:
                row = int(pair[0]) - 1
                col = int(pair[1]) - 1
                output.append(POLYBIUS_GRID[row][col])
            return ok({"result": "".join(output), "pairs": pairs})
        except Exception as exc:
            return err(f"tap_code_decode failed: {exc}")

    @mcp.tool()
    def phone_keyboard_decode(code: str) -> Dict[str, Any]:
        """Decode multi-tap phone keypad sequences such as 44 33 555 555 666."""
        try:
            tokens = re.findall(r"[0-9]+", code)
            output: list[str] = []
            for token in tokens:
                if token == "0":
                    output.append(" ")
                    continue
                letters = PHONE_KEYPAD.get(token[0])
                if not letters or any(char != token[0] for char in token):
                    output.append("?")
                    continue
                output.append(letters[(len(token) - 1) % len(letters)])
            return ok({"result": "".join(output), "tokens": tokens})
        except Exception as exc:
            return err(f"phone_keyboard_decode failed: {exc}")

    @mcp.tool()
    def keyboard_coord_decode(code: str) -> Dict[str, Any]:
        """Decode simple QWERTY row-column coordinates such as 11 12 13."""
        try:
            tokens = re.findall(r"[123][0-9aA-Z]", code)
            output = "".join(QWERTY_COORDS.get(token.lower(), "?") for token in tokens)
            return ok({"result": output, "tokens": tokens})
        except Exception as exc:
            return err(f"keyboard_coord_decode failed: {exc}")

    @mcp.tool()
    def bacon_decode(text: str, a_char: str = "a", b_char: str = "b") -> Dict[str, Any]:
        """Decode Bacon's cipher from two custom marker characters."""
        try:
            if len(a_char) != 1 or len(b_char) != 1:
                raise ValueError("a_char and b_char must each be a single character")
            normalized = text.replace(a_char, "A").replace(b_char, "B")
            return ok({"result": _decode_bacon(normalized)})
        except Exception as exc:
            return err(f"bacon_decode failed: {exc}")

    @mcp.tool()
    def bacon_decode_by_case(text: str) -> Dict[str, Any]:
        """Decode Bacon's cipher by treating lowercase as A and uppercase as B."""
        try:
            normalized = "".join("B" if char.isupper() else "A" for char in text if char.isalpha())
            return ok({"result": _decode_bacon(normalized)})
        except Exception as exc:
            return err(f"bacon_decode_by_case failed: {exc}")

    @mcp.tool()
    def flag_search(
        data: str,
        patterns: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Search text for common flag formats and custom regex patterns."""
        try:
            regexes = patterns or [
                r"flag\{[^}\n]{1,200}\}",
                r"ctf\{[^}\n]{1,200}\}",
                r"dasctf\{[^}\n]{1,200}\}",
                r"key\{[^}\n]{1,200}\}",
            ]
            matches = []
            for pattern in regexes:
                for match in re.finditer(pattern, data, flags=re.IGNORECASE):
                    matches.append(
                        {
                            "pattern": pattern,
                            "match": match.group(0),
                            "start": match.start(),
                            "end": match.end(),
                        }
                    )
            return ok({"count": len(matches), "matches": matches})
        except Exception as exc:
            return err(f"flag_search failed: {exc}")

    @mcp.tool()
    def numbers_to_text(data: str, base: Literal[2, 8, 10, 16] = 10) -> Dict[str, Any]:
        """Convert a numeric sequence into text using the selected base."""
        try:
            tokens = re.findall(r"[0-9A-Fa-f]+", data)
            chars = [chr(int(token, base)) for token in tokens]
            return ok({"result": "".join(chars), "tokens": tokens})
        except Exception as exc:
            return err(f"numbers_to_text failed: {exc}")

    @mcp.tool()
    def text_to_numbers(text: str, base: Literal[2, 8, 10, 16] = 10) -> Dict[str, Any]:
        """Convert text into a numeric sequence using the selected base."""
        try:
            if base == 2:
                values = [format(ord(char), "08b") for char in text]
            elif base == 8:
                values = [format(ord(char), "03o") for char in text]
            elif base == 10:
                values = [str(ord(char)) for char in text]
            else:
                values = [format(ord(char), "02x") for char in text]
            return ok({"result": " ".join(values), "tokens": values})
        except Exception as exc:
            return err(f"text_to_numbers failed: {exc}")

    @mcp.tool()
    def haversine_distance(lat1: float, lon1: float, lat2: float, lon2: float) -> Dict[str, Any]:
        """Calculate great-circle distance between two latitude/longitude pairs."""
        try:
            radius_km = 6371.0088
            phi1 = math.radians(lat1)
            phi2 = math.radians(lat2)
            d_phi = math.radians(lat2 - lat1)
            d_lambda = math.radians(lon2 - lon1)
            a = (
                math.sin(d_phi / 2) ** 2
                + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
            )
            c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
            km = radius_km * c
            return ok({"kilometers": km, "meters": km * 1000, "miles": km * 0.621371})
        except Exception as exc:
            return err(f"haversine_distance failed: {exc}")
