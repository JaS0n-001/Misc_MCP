from __future__ import annotations

import base64
import re
from typing import Any, Dict, Literal

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, normalize_base64_padding, ok

try:
    from Crypto.Cipher import AES, ARC4, DES, DES3
    from Crypto.Util.Padding import pad, unpad

    HAS_PYCRYPTODOME = True
except Exception:
    AES = None  # type: ignore[assignment]
    DES = None  # type: ignore[assignment]
    DES3 = None  # type: ignore[assignment]
    ARC4 = None  # type: ignore[assignment]
    pad = None  # type: ignore[assignment]
    unpad = None  # type: ignore[assignment]
    HAS_PYCRYPTODOME = False


AlgorithmName = Literal["aes", "des", "3des", "des3", "tdes"]
ModeName = Literal["ecb", "cbc", "cfb", "ofb", "ctr"]
EncodingName = Literal["utf-8", "hex", "base64"]
PaddingName = Literal["none", "pkcs7", "zero"]


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "pycryptodome": HAS_PYCRYPTODOME,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "crypto_block_encrypt": HAS_PYCRYPTODOME,
        "crypto_block_decrypt": HAS_PYCRYPTODOME,
        "crypto_pkcs7_pad": HAS_PYCRYPTODOME,
        "crypto_pkcs7_unpad": HAS_PYCRYPTODOME,
        "crypto_rc4": HAS_PYCRYPTODOME,
        "crypto_aes": HAS_PYCRYPTODOME,
        "crypto_des": HAS_PYCRYPTODOME,
        "crypto_3des": HAS_PYCRYPTODOME,
    }


def _decode_bytes(value: str, encoding: EncodingName) -> bytes:
    if encoding == "utf-8":
        return value.encode("utf-8")
    if encoding == "hex":
        cleaned = re.sub(r"\s+", "", value)
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        if len(cleaned) % 2 != 0:
            raise ValueError("hex input must have an even number of characters")
        return bytes.fromhex(cleaned)
    return base64.b64decode(normalize_base64_padding(value))


def _byte_views(data: bytes) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "length": len(data),
        "hex": data.hex(),
        "base64": base64.b64encode(data).decode("ascii"),
    }
    try:
        payload["utf8"] = data.decode("utf-8")
        payload["utf8_decodable"] = True
    except UnicodeDecodeError:
        payload["utf8_decodable"] = False
    return payload


def _cipher_spec(algorithm: AlgorithmName) -> tuple[Any, int, set[int]]:
    normalized = "3des" if algorithm in {"3des", "des3", "tdes"} else algorithm
    if normalized == "aes":
        return AES, 16, {16, 24, 32}
    if normalized == "des":
        return DES, 8, {8}
    return DES3, 8, {16, 24}


def _normalize_key(algorithm: AlgorithmName, key: bytes) -> bytes:
    _, _, valid_sizes = _cipher_spec(algorithm)
    if len(key) not in valid_sizes:
        expected = ", ".join(str(size) for size in sorted(valid_sizes))
        raise ValueError(f"{algorithm} key must be {expected} bytes, got {len(key)}")
    if algorithm in {"3des", "des3", "tdes"}:
        return DES3.adjust_key_parity(key)
    return key


def _apply_padding(data: bytes, padding_mode: PaddingName, block_size: int) -> bytes:
    if padding_mode == "none":
        return data
    if padding_mode == "pkcs7":
        return pad(data, block_size)
    remainder = len(data) % block_size
    if remainder == 0:
        return data
    return data + (b"\x00" * (block_size - remainder))


def _remove_padding(data: bytes, padding_mode: PaddingName, block_size: int) -> bytes:
    if padding_mode == "none":
        return data
    if padding_mode == "pkcs7":
        return unpad(data, block_size)
    return data.rstrip(b"\x00")


def _build_cipher(
    algorithm: AlgorithmName,
    mode: ModeName,
    key: bytes,
    iv: bytes,
    nonce: bytes,
) -> Any:
    cipher_cls, block_size, _ = _cipher_spec(algorithm)

    if mode == "ecb":
        return cipher_cls.new(key, cipher_cls.MODE_ECB)

    if mode in {"cbc", "cfb", "ofb"}:
        if not iv:
            raise ValueError(f"{mode} mode requires an IV")
        if len(iv) != block_size:
            raise ValueError(f"{mode} mode IV must be {block_size} bytes, got {len(iv)}")
        kwargs: Dict[str, Any] = {"iv": iv}
        if mode == "cbc":
            return cipher_cls.new(key, cipher_cls.MODE_CBC, **kwargs)
        if mode == "cfb":
            kwargs["segment_size"] = block_size * 8
            return cipher_cls.new(key, cipher_cls.MODE_CFB, **kwargs)
        return cipher_cls.new(key, cipher_cls.MODE_OFB, **kwargs)

    if not nonce:
        raise ValueError("ctr mode requires a nonce for deterministic encryption/decryption")
    return cipher_cls.new(key, cipher_cls.MODE_CTR, nonce=nonce)


def register_crypto_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def crypto_block_encrypt(
        data: str,
        key: str,
        algorithm: AlgorithmName = "aes",
        mode: ModeName = "ecb",
        data_encoding: EncodingName = "utf-8",
        key_encoding: EncodingName = "utf-8",
        iv: str = "",
        iv_encoding: EncodingName = "hex",
        nonce: str = "",
        nonce_encoding: EncodingName = "hex",
        padding: PaddingName = "pkcs7",
    ) -> Dict[str, Any]:
        """Encrypt text or bytes with AES, DES, or 3DES for misc/CTF workflows."""
        try:
            if not HAS_PYCRYPTODOME:
                return err("crypto_block_encrypt requires pycryptodome")

            plaintext = _decode_bytes(data, data_encoding)
            normalized_key = _normalize_key(algorithm, _decode_bytes(key, key_encoding))
            iv_bytes = _decode_bytes(iv, iv_encoding) if iv else b""
            nonce_bytes = _decode_bytes(nonce, nonce_encoding) if nonce else b""
            _, block_size, _ = _cipher_spec(algorithm)
            padded = _apply_padding(plaintext, padding, block_size)
            cipher = _build_cipher(algorithm, mode, normalized_key, iv_bytes, nonce_bytes)
            ciphertext = cipher.encrypt(padded)

            payload = {
                "algorithm": algorithm,
                "mode": mode,
                "padding": padding,
                "key_size_bytes": len(normalized_key),
                "plaintext": _byte_views(plaintext),
                "ciphertext": _byte_views(ciphertext),
            }
            if iv_bytes:
                payload["iv"] = _byte_views(iv_bytes)
            if nonce_bytes:
                payload["nonce"] = _byte_views(nonce_bytes)
            return ok(payload)
        except Exception as exc:
            return err(f"crypto_block_encrypt failed: {exc}")

    @mcp.tool()
    def crypto_block_decrypt(
        data: str,
        key: str,
        algorithm: AlgorithmName = "aes",
        mode: ModeName = "ecb",
        data_encoding: EncodingName = "hex",
        key_encoding: EncodingName = "utf-8",
        iv: str = "",
        iv_encoding: EncodingName = "hex",
        nonce: str = "",
        nonce_encoding: EncodingName = "hex",
        padding: PaddingName = "pkcs7",
    ) -> Dict[str, Any]:
        """Decrypt AES, DES, or 3DES ciphertext and return multiple byte views."""
        try:
            if not HAS_PYCRYPTODOME:
                return err("crypto_block_decrypt requires pycryptodome")

            ciphertext = _decode_bytes(data, data_encoding)
            normalized_key = _normalize_key(algorithm, _decode_bytes(key, key_encoding))
            iv_bytes = _decode_bytes(iv, iv_encoding) if iv else b""
            nonce_bytes = _decode_bytes(nonce, nonce_encoding) if nonce else b""
            _, block_size, _ = _cipher_spec(algorithm)
            cipher = _build_cipher(algorithm, mode, normalized_key, iv_bytes, nonce_bytes)
            decrypted = cipher.decrypt(ciphertext)
            plaintext = _remove_padding(decrypted, padding, block_size)

            payload = {
                "algorithm": algorithm,
                "mode": mode,
                "padding": padding,
                "key_size_bytes": len(normalized_key),
                "ciphertext": _byte_views(ciphertext),
                "plaintext": _byte_views(plaintext),
            }
            if iv_bytes:
                payload["iv"] = _byte_views(iv_bytes)
            if nonce_bytes:
                payload["nonce"] = _byte_views(nonce_bytes)
            return ok(payload)
        except Exception as exc:
            return err(f"crypto_block_decrypt failed: {exc}")

    @mcp.tool()
    def crypto_pkcs7_pad(
        data: str,
        block_size: int = 16,
        data_encoding: EncodingName = "utf-8",
    ) -> Dict[str, Any]:
        """Apply PKCS#7 padding to text or bytes."""
        try:
            if not HAS_PYCRYPTODOME:
                return err("crypto_pkcs7_pad requires pycryptodome")
            if not (1 <= block_size <= 255):
                return err("block_size must be between 1 and 255")
            raw = _decode_bytes(data, data_encoding)
            padded = pad(raw, block_size)
            return ok({"block_size": block_size, "input": _byte_views(raw), "output": _byte_views(padded)})
        except Exception as exc:
            return err(f"crypto_pkcs7_pad failed: {exc}")

    @mcp.tool()
    def crypto_pkcs7_unpad(
        data: str,
        block_size: int = 16,
        data_encoding: EncodingName = "hex",
    ) -> Dict[str, Any]:
        """Remove PKCS#7 padding from text or bytes."""
        try:
            if not HAS_PYCRYPTODOME:
                return err("crypto_pkcs7_unpad requires pycryptodome")
            if not (1 <= block_size <= 255):
                return err("block_size must be between 1 and 255")
            raw = _decode_bytes(data, data_encoding)
            unpadded = unpad(raw, block_size)
            return ok({"block_size": block_size, "input": _byte_views(raw), "output": _byte_views(unpadded)})
        except Exception as exc:
            return err(f"crypto_pkcs7_unpad failed: {exc}")

    @mcp.tool()
    def crypto_rc4(
        data: str,
        key: str,
        data_encoding: EncodingName = "utf-8",
        key_encoding: EncodingName = "utf-8",
    ) -> Dict[str, Any]:
        """Encrypt or decrypt bytes with RC4."""
        try:
            if not HAS_PYCRYPTODOME:
                return err("crypto_rc4 requires pycryptodome")
            raw = _decode_bytes(data, data_encoding)
            key_bytes = _decode_bytes(key, key_encoding)
            transformed = ARC4.new(key_bytes).encrypt(raw)
            return ok(
                {
                    "key_size_bytes": len(key_bytes),
                    "input": _byte_views(raw),
                    "output": _byte_views(transformed),
                }
            )
        except Exception as exc:
            return err(f"crypto_rc4 failed: {exc}")
