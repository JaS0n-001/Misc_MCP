from __future__ import annotations

import base64
import binascii
import bz2
import gzip
import html
import lzma
import math
import re
import urllib.parse
import zlib
from collections import deque
from typing import Any, Dict, Iterable, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, normalize_base64_padding, ok, validate_count


BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
BASE91_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "!#$%&()*+,./:;<=>?@[]^_`{|}~\""
)
PRINTABLE_BYTES = set(range(32, 127)) | {9, 10, 13}
COMMON_FLAG_REGEX = r"(flag|ctf|key|dasctf|actf|pctf|hfctf|hitcon)\{[^{}\n]{0,256}\}"


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "rot_bruteforce": True,
        "xor_single_byte_bruteforce": True,
        "common_decode_attempts": True,
        "encoding_chain_search": True,
        "base_n_decode": True,
        "number_sequence_convert": True,
        "text_entropy": True,
        "xor_known_plaintext_recover_key": True,
        "multi_round_unescape": True,
    }


def _coerce_bytes(text: str, input_encoding: Literal["utf-8", "hex", "base64", "latin-1"]) -> bytes:
    if input_encoding == "utf-8":
        return text.encode("utf-8")
    if input_encoding == "latin-1":
        return text.encode("latin-1", errors="ignore")
    if input_encoding == "hex":
        cleaned = re.sub(r"\s+", "", text)
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        if len(cleaned) % 2 == 1:
            cleaned = "0" + cleaned
        return bytes.fromhex(cleaned)
    return base64.b64decode(normalize_base64_padding(text), validate=False)


def _render_bytes(data: bytes) -> Dict[str, Any]:
    printable_ratio = (sum(byte in PRINTABLE_BYTES for byte in data) / len(data)) if data else 0.0
    try:
        utf8 = data.decode("utf-8")
    except Exception:
        utf8 = None
    try:
        latin1 = data.decode("latin-1")
    except Exception:
        latin1 = None
    return {
        "length": len(data),
        "hex": data.hex(),
        "base64": base64.b64encode(data).decode("ascii"),
        "utf8": utf8,
        "latin1": latin1,
        "printable_ratio": round(printable_ratio, 4),
    }


def _score_text(value: str) -> float:
    if not value:
        return 0.0
    lowered = value.lower()
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in value) / len(value)
    common_bonus = 0.0
    for token in ("flag", "ctf", "http", "the", "this", "that", "you", "密码", "hint"):
        common_bonus += lowered.count(token) * 4.0
    regex_bonus = 30.0 if re.search(COMMON_FLAG_REGEX, value, re.IGNORECASE) else 0.0
    ascii_bonus = sum(ch in " etaoinshrdlcumwfgypbvkjxqzETAOINSHRDLCUMWFGYPBVKJXQZ" for ch in value) / max(1, len(value))
    return printable * 20.0 + common_bonus + regex_bonus + ascii_bonus * 10.0


def _rot_shift(text: str, shift: int, rot47: bool = False) -> str:
    output: list[str] = []
    for char in text:
        code = ord(char)
        if rot47 and 33 <= code <= 126:
            output.append(chr(33 + ((code - 33 + shift) % 94)))
        elif "a" <= char <= "z":
            output.append(chr(ord("a") + ((code - ord("a") + shift) % 26)))
        elif "A" <= char <= "Z":
            output.append(chr(ord("A") + ((code - ord("A") + shift) % 26)))
        else:
            output.append(char)
    return "".join(output)


def _looks_like_hex(text: str) -> bool:
    cleaned = re.sub(r"\s+", "", text)
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    return bool(cleaned) and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned) is not None


def _looks_like_base32(text: str) -> bool:
    cleaned = re.sub(r"\s+", "", text).rstrip("=")
    return bool(cleaned) and re.fullmatch(r"[A-Z2-7]+", cleaned.upper()) is not None


def _looks_like_base64(text: str) -> bool:
    cleaned = re.sub(r"\s+", "", text)
    return bool(cleaned) and re.fullmatch(r"[A-Za-z0-9+/=_-]+", cleaned) is not None and len(cleaned) >= 8


def _bytes_to_text_candidates(data: bytes) -> list[str]:
    candidates: list[str] = []
    for encoding in ("utf-8", "utf-16le", "utf-16be", "latin-1"):
        try:
            decoded = data.decode(encoding)
        except Exception:
            continue
        if decoded and decoded not in candidates:
            candidates.append(decoded)
    return candidates or [data.decode("latin-1", errors="replace")]


def _decompress_candidates(data: bytes) -> list[tuple[str, bytes]]:
    outputs: list[tuple[str, bytes]] = []
    handlers = [
        ("zlib", lambda payload: zlib.decompress(payload)),
        ("gzip", lambda payload: gzip.decompress(payload)),
        ("bz2", lambda payload: bz2.decompress(payload)),
        ("lzma", lambda payload: lzma.decompress(payload)),
    ]
    for name, handler in handlers:
        try:
            decoded = handler(data)
        except Exception:
            continue
        outputs.append((name, decoded))
    return outputs


def _base58_decode(text: str) -> bytes:
    value = 0
    for char in text.strip():
        if char not in BASE58_ALPHABET:
            raise ValueError(f"invalid Base58 character: {char!r}")
        value = (value * 58) + BASE58_ALPHABET.index(char)
    output = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    padding = len(text) - len(text.lstrip("1"))
    return (b"\x00" * padding) + output


def _base62_decode(text: str, alphabet: str = BASE62_ALPHABET) -> bytes:
    value = 0
    cleaned = text.strip()
    for char in cleaned:
        if char not in alphabet:
            raise ValueError(f"invalid Base62 character: {char!r}")
        value = (value * 62) + alphabet.index(char)
    output = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    padding = len(cleaned) - len(cleaned.lstrip(alphabet[0]))
    return (b"\x00" * padding) + output


def _base91_decode(text: str) -> bytes:
    table = {char: index for index, char in enumerate(BASE91_ALPHABET)}
    value = -1
    bit_buffer = 0
    bit_count = 0
    output = bytearray()
    for char in text:
        if char not in table:
            continue
        if value < 0:
            value = table[char]
            continue
        value += table[char] * 91
        bit_buffer |= value << bit_count
        bit_count += 13 if (value & 8191) > 88 else 14
        while bit_count > 7:
            output.append(bit_buffer & 0xFF)
            bit_buffer >>= 8
            bit_count -= 8
        value = -1
    if value >= 0:
        output.append((bit_buffer | (value << bit_count)) & 0xFF)
    return bytes(output)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    entropy = 0.0
    total = len(data)
    for count in counts:
        if not count:
            continue
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def _apply_common_decoders(text: str, include_rot: bool) -> list[tuple[str, str]]:
    outputs: list[tuple[str, str]] = []

    def add(method: str, value: str) -> None:
        if value and value != text and all(existing_value != value for _, existing_value in outputs):
            outputs.append((method, value))

    add("url_decode", urllib.parse.unquote(text))
    add("html_unescape", html.unescape(text))
    try:
        add("unicode_escape", text.encode("utf-8").decode("unicode_escape"))
    except Exception:
        pass
    try:
        add("raw_unicode_escape", text.encode("utf-8").decode("raw_unicode_escape"))
    except Exception:
        pass

    if _looks_like_hex(text):
        try:
            data = _coerce_bytes(text, "hex")
            for candidate in _bytes_to_text_candidates(data):
                add("hex_decode", candidate)
            for name, payload in _decompress_candidates(data):
                for candidate in _bytes_to_text_candidates(payload):
                    add(f"hex_decode+{name}", candidate)
        except Exception:
            pass

    if _looks_like_base64(text):
        try:
            data = _coerce_bytes(text, "base64")
            for candidate in _bytes_to_text_candidates(data):
                add("base64_decode", candidate)
            for name, payload in _decompress_candidates(data):
                for candidate in _bytes_to_text_candidates(payload):
                    add(f"base64_decode+{name}", candidate)
        except Exception:
            pass

    if _looks_like_base32(text):
        try:
            data = base64.b32decode(normalize_base64_padding(re.sub(r"\s+", "", text).upper()), casefold=True)
            for candidate in _bytes_to_text_candidates(data):
                add("base32_decode", candidate)
        except Exception:
            pass

    try:
        data = base64.b85decode(text.encode("ascii"))
        for candidate in _bytes_to_text_candidates(data):
            add("base85_decode", candidate)
    except Exception:
        pass

    if include_rot:
        for shift in range(1, 26):
            add(f"rot{shift}", _rot_shift(text, shift))

    return outputs


def register_encoding_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def rot_bruteforce(
        text: str,
        include_rot47: bool = False,
        top_n: int = 10,
    ) -> Dict[str, object]:
        """Bruteforce Caesar/ROT shifts and rank the most readable candidates."""
        try:
            validate_count(top_n, 1, 50)
            candidates: list[dict[str, object]] = []
            for shift in range(1, 26):
                decoded = _rot_shift(text, shift)
                candidates.append({"cipher": f"rot{shift}", "text": decoded, "score": round(_score_text(decoded), 4)})
            if include_rot47:
                for shift in range(1, 94):
                    decoded = _rot_shift(text, shift, rot47=True)
                    candidates.append({"cipher": f"rot47+{shift}", "text": decoded, "score": round(_score_text(decoded), 4)})
            candidates.sort(key=lambda item: float(item["score"]), reverse=True)
            return ok({"count": len(candidates), "top_candidates": candidates[:top_n]})
        except Exception as exc:
            return err(f"rot_bruteforce failed: {exc}")

    @mcp.tool()
    def xor_single_byte_bruteforce(
        text: str,
        input_encoding: Literal["utf-8", "hex", "base64", "latin-1"] = "hex",
        top_n: int = 10,
    ) -> Dict[str, object]:
        """Bruteforce a single-byte XOR key against text-like plaintext output."""
        try:
            validate_count(top_n, 1, 50)
            payload = _coerce_bytes(text, input_encoding)
            candidates: list[dict[str, object]] = []
            for key in range(256):
                decoded = bytes(byte ^ key for byte in payload)
                preview = decoded.decode("utf-8", errors="replace")
                candidates.append(
                    {
                        "key_int": key,
                        "key_hex": f"{key:02x}",
                        "text": preview,
                        "score": round(_score_text(preview), 4),
                    }
                )
            candidates.sort(key=lambda item: float(item["score"]), reverse=True)
            return ok({"input_encoding": input_encoding, "top_candidates": candidates[:top_n]})
        except Exception as exc:
            return err(f"xor_single_byte_bruteforce failed: {exc}")

    @mcp.tool()
    def common_decode_attempts(
        text: str,
        max_rounds: int = 3,
        include_rot: bool = False,
        top_n: int = 20,
    ) -> Dict[str, object]:
        """Try common URL/HTML/Unicode/Base64/Hex/decompression decoding steps and rank results."""
        try:
            validate_count(max_rounds, 1, 6)
            validate_count(top_n, 1, 100)
            seen = {text}
            queue = deque([(text, [])])
            candidates: list[dict[str, object]] = []
            while queue:
                current, chain = queue.popleft()
                if len(chain) >= max_rounds:
                    continue
                for method, decoded in _apply_common_decoders(current, include_rot):
                    if decoded in seen:
                        continue
                    seen.add(decoded)
                    new_chain = [*chain, method]
                    candidates.append(
                        {
                            "chain": new_chain,
                            "rounds": len(new_chain),
                            "score": round(_score_text(decoded), 4),
                            "result": decoded,
                        }
                    )
                    queue.append((decoded, new_chain))
            candidates.sort(key=lambda item: (float(item["score"]), -int(item["rounds"])), reverse=True)
            return ok({"candidate_count": len(candidates), "top_candidates": candidates[:top_n]})
        except Exception as exc:
            return err(f"common_decode_attempts failed: {exc}")

    @mcp.tool()
    def encoding_chain_search(
        text: str,
        max_depth: int = 3,
        target_regex: str = COMMON_FLAG_REGEX,
        max_states: int = 400,
    ) -> Dict[str, object]:
        """Search multi-step decoding chains such as Base64+Hex+ROT+decompress for likely flags or readable text."""
        try:
            validate_count(max_depth, 1, 6)
            validate_count(max_states, 10, 5000)
            compiled_target = re.compile(target_regex, re.IGNORECASE)
            seen = {text}
            queue = deque([(text, [])])
            results: list[dict[str, object]] = []
            explored = 0

            while queue and explored < max_states:
                current, chain = queue.popleft()
                explored += 1
                if compiled_target.search(current):
                    results.append(
                        {
                            "chain": chain,
                            "matched": compiled_target.findall(current),
                            "score": round(_score_text(current), 4),
                            "result": current,
                        }
                    )
                if len(chain) >= max_depth:
                    continue
                for method, decoded in _apply_common_decoders(current, include_rot=True):
                    if decoded in seen:
                        continue
                    seen.add(decoded)
                    queue.append((decoded, [*chain, method]))

            ranked = sorted(
                results or [{"chain": [], "matched": [], "score": round(_score_text(text), 4), "result": text}],
                key=lambda item: float(item["score"]),
                reverse=True,
            )
            return ok({"explored_states": explored, "match_count": len(results), "results": ranked[:25]})
        except Exception as exc:
            return err(f"encoding_chain_search failed: {exc}")

    @mcp.tool()
    def base_n_decode(
        text: str,
        base: Literal["16", "32", "58", "62", "64", "85", "91"] = "64",
        alphabet: str = BASE62_ALPHABET,
    ) -> Dict[str, object]:
        """Decode Base16/32/58/62/64/85/91 text and return multiple byte views."""
        try:
            cleaned = re.sub(r"\s+", "", text)
            if base == "16":
                data = bytes.fromhex(cleaned[2:] if cleaned.startswith("0x") else cleaned)
            elif base == "32":
                data = base64.b32decode(normalize_base64_padding(cleaned.upper()), casefold=True)
            elif base == "58":
                data = _base58_decode(cleaned)
            elif base == "62":
                if len(alphabet) != 62 or len(set(alphabet)) != 62:
                    return err("alphabet must contain exactly 62 unique characters")
                data = _base62_decode(cleaned, alphabet)
            elif base == "64":
                data = base64.b64decode(normalize_base64_padding(cleaned), validate=False)
            elif base == "85":
                try:
                    data = base64.a85decode(cleaned.encode("ascii"))
                except Exception:
                    data = base64.b85decode(cleaned.encode("ascii"))
            elif base == "91":
                data = _base91_decode(cleaned)
            else:
                return err(f"unsupported base: {base}")
            return ok({"base": int(base), "decoded": _render_bytes(data)})
        except Exception as exc:
            return err(f"base_n_decode failed: {exc}")

    @mcp.tool()
    def number_sequence_convert(
        text: str,
        mode: Literal["numbers_to_text", "text_to_numbers"] = "numbers_to_text",
        base: Literal[2, 8, 10, 16] = 10,
        separator: str = " ",
        byte_width: int = 8,
    ) -> Dict[str, object]:
        """Convert between text and binary/octal/decimal/hex number sequences."""
        try:
            if mode == "text_to_numbers":
                parts = []
                for byte in text.encode("utf-8"):
                    if base == 2:
                        parts.append(format(byte, f"0{byte_width}b"))
                    elif base == 8:
                        parts.append(format(byte, "03o"))
                    elif base == 10:
                        parts.append(str(byte))
                    else:
                        parts.append(format(byte, "02x"))
                return ok({"mode": mode, "base": base, "result": separator.join(parts)})

            tokens = [token for token in re.split(rf"{re.escape(separator)}+|\s+", text.strip()) if token]
            if not tokens:
                return err("no numeric tokens found")
            values = [int(token, base) for token in tokens]
            if any(value < 0 or value > 255 for value in values):
                return err("all numeric values must be between 0 and 255")
            data = bytes(values)
            return ok({"mode": mode, "base": base, "decoded": _render_bytes(data)})
        except Exception as exc:
            return err(f"number_sequence_convert failed: {exc}")

    @mcp.tool()
    def text_entropy(
        text: str,
        input_encoding: Literal["utf-8", "hex", "base64", "latin-1"] = "utf-8",
    ) -> Dict[str, object]:
        """Calculate Shannon entropy for text or encoded bytes."""
        try:
            data = _coerce_bytes(text, input_encoding)
            return ok(
                {
                    "input_encoding": input_encoding,
                    "length": len(data),
                    "entropy": round(_entropy(data), 6),
                    "rendered": _render_bytes(data),
                }
            )
        except Exception as exc:
            return err(f"text_entropy failed: {exc}")

    @mcp.tool()
    def xor_known_plaintext_recover_key(
        ciphertext: str,
        known_plaintext: str,
        input_encoding: Literal["utf-8", "hex", "base64", "latin-1"] = "hex",
        offset: int = 0,
        max_key_length: int = 64,
    ) -> Dict[str, object]:
        """Recover repeating XOR key candidates from known plaintext at a given offset."""
        try:
            validate_count(max_key_length, 1, 4096)
            cipher_bytes = _coerce_bytes(ciphertext, input_encoding)
            plain_bytes = known_plaintext.encode("utf-8")
            if offset < 0 or offset + len(plain_bytes) > len(cipher_bytes):
                return err("known plaintext range exceeds ciphertext length")

            key_segment = bytes(cipher_bytes[offset + index] ^ plain_bytes[index] for index in range(len(plain_bytes)))
            candidates: list[dict[str, object]] = []
            for key_length in range(1, min(max_key_length, len(key_segment)) + 1):
                valid = True
                for index, byte in enumerate(key_segment):
                    if key_segment[index % key_length] != byte:
                        valid = False
                        break
                if not valid:
                    continue
                key = key_segment[:key_length]
                candidates.append(
                    {
                        "key_length": key_length,
                        "key_hex": key.hex(),
                        "key_utf8": key.decode("utf-8", errors="replace"),
                    }
                )
            return ok({"offset": offset, "known_plaintext_length": len(plain_bytes), "candidates": candidates})
        except Exception as exc:
            return err(f"xor_known_plaintext_recover_key failed: {exc}")

    @mcp.tool()
    def multi_round_unescape(
        text: str,
        rounds: int = 3,
    ) -> Dict[str, object]:
        """Repeatedly apply URL, HTML, and Unicode unescaping to text."""
        try:
            validate_count(rounds, 1, 10)
            history: list[dict[str, str]] = []
            current = text
            for round_index in range(rounds):
                next_value = urllib.parse.unquote(current)
                next_value = html.unescape(next_value)
                try:
                    next_value = next_value.encode("utf-8").decode("unicode_escape")
                except Exception:
                    pass
                history.append({"round": str(round_index + 1), "value": next_value})
                if next_value == current:
                    break
                current = next_value
            return ok({"rounds_applied": len(history), "final": current, "history": history})
        except Exception as exc:
            return err(f"multi_round_unescape failed: {exc}")
