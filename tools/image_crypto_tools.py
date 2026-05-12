from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Dict, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok

try:
    from PIL import Image

    HAS_PIL = True
except Exception:
    Image = None  # type: ignore[assignment]
    HAS_PIL = False

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    HAS_CRYPTOGRAPHY = True
except Exception:
    hashes = None  # type: ignore[assignment]
    AESGCM = None  # type: ignore[assignment]
    PBKDF2HMAC = None  # type: ignore[assignment]
    HAS_CRYPTOGRAPHY = False


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "pillow": HAS_PIL,
        "cryptography": HAS_CRYPTOGRAPHY,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "image_xor_cipher": HAS_PIL,
        "image_aes_encrypt": HAS_CRYPTOGRAPHY,
        "image_aes_decrypt": HAS_CRYPTOGRAPHY,
        "image_lsb_embed_text": HAS_PIL,
        "image_lsb_extract_text": HAS_PIL,
    }


def _save_format_for_path(output_path: Path, original_format: Optional[str]) -> Optional[str]:
    if output_path.suffix:
        suffix = output_path.suffix.lstrip(".").upper()
        return "JPEG" if suffix == "JPG" else suffix
    return original_format


def _keystream(password: str, length: int, salt: bytes) -> bytes:
    stream = bytearray()
    counter = 0
    seed = password.encode("utf-8")
    while len(stream) < length:
        digest = hashlib.sha256(seed + salt + counter.to_bytes(8, "big")).digest()
        stream.extend(digest)
        counter += 1
    return bytes(stream[:length])


def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    if not HAS_CRYPTOGRAPHY:
        raise RuntimeError("cryptography is unavailable")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def register_image_crypto_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def image_xor_cipher(
        file_path: str,
        output_path: str,
        password: str,
        include_alpha: bool = True,
    ) -> Dict[str, object]:
        """Encrypt or decrypt an image in-place using a password-derived XOR keystream."""
        try:
            if not HAS_PIL:
                return err("image_xor_cipher requires Pillow")

            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)

            with Image.open(source) as image:
                mode = "RGBA" if ("A" in image.getbands()) else "RGB"
                working = image.convert(mode)
                raw = bytearray(working.tobytes())
                channels = len(working.getbands())
                salt = hashlib.sha256(str(source).encode("utf-8")).digest()[:8]

                if include_alpha or channels < 4:
                    xor_stream = _keystream(password, len(raw), salt)
                    transformed = bytes(value ^ xor_stream[index] for index, value in enumerate(raw))
                else:
                    xor_stream = _keystream(password, len(raw) - (len(raw) // channels), salt)
                    transformed_bytes = bytearray(raw)
                    stream_index = 0
                    for offset in range(0, len(raw), channels):
                        for channel in range(channels):
                            if channel == channels - 1:
                                continue
                            transformed_bytes[offset + channel] ^= xor_stream[stream_index]
                            stream_index += 1
                    transformed = bytes(transformed_bytes)

                encrypted = Image.frombytes(mode, working.size, transformed)
                save_format = _save_format_for_path(target, image.format)
                encrypted.save(target, format=save_format)

            return ok(
                {
                    "file_path": str(source),
                    "output_path": str(target),
                    "width": encrypted.width,
                    "height": encrypted.height,
                    "mode": encrypted.mode,
                    "include_alpha": include_alpha,
                    "output_format": save_format,
                }
            )
        except Exception as exc:
            return err(f"image_xor_cipher failed: {exc}")

    @mcp.tool()
    def image_aes_encrypt(
        file_path: str,
        output_path: str,
        password: str,
        aad: Optional[str] = None,
        iterations: int = 390000,
    ) -> Dict[str, object]:
        """Encrypt the exact bytes of an image file using AES-GCM."""
        try:
            if not HAS_CRYPTOGRAPHY:
                return err("image_aes_encrypt requires cryptography")

            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)

            plaintext = source.read_bytes()
            salt = os.urandom(16)
            nonce = os.urandom(12)
            key = _derive_key(password, salt, iterations)
            aesgcm = AESGCM(key)
            ciphertext = aesgcm.encrypt(nonce, plaintext, aad.encode("utf-8") if aad else None)

            envelope = {
                "format": "misc-mcp-image-aesgcm-v1",
                "source_name": source.name,
                "iterations": iterations,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
                "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            }
            target.write_text(json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8")

            return ok(
                {
                    "file_path": str(source),
                    "output_path": str(target),
                    "ciphertext_size": len(ciphertext),
                    "format": envelope["format"],
                }
            )
        except Exception as exc:
            return err(f"image_aes_encrypt failed: {exc}")

    @mcp.tool()
    def image_aes_decrypt(
        file_path: str,
        output_path: str,
        password: str,
        aad: Optional[str] = None,
    ) -> Dict[str, object]:
        """Decrypt an AES-GCM image envelope created by image_aes_encrypt."""
        try:
            if not HAS_CRYPTOGRAPHY:
                return err("image_aes_decrypt requires cryptography")

            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)

            envelope = json.loads(source.read_text(encoding="utf-8"))
            salt = base64.b64decode(envelope["salt_b64"])
            nonce = base64.b64decode(envelope["nonce_b64"])
            ciphertext = base64.b64decode(envelope["ciphertext_b64"])
            iterations = int(envelope["iterations"])

            key = _derive_key(password, salt, iterations)
            aesgcm = AESGCM(key)
            plaintext = aesgcm.decrypt(nonce, ciphertext, aad.encode("utf-8") if aad else None)
            target.write_bytes(plaintext)

            return ok(
                {
                    "file_path": str(source),
                    "output_path": str(target),
                    "plaintext_size": len(plaintext),
                    "source_name": envelope.get("source_name"),
                }
            )
        except Exception as exc:
            return err(f"image_aes_decrypt failed: {exc}")

    @mcp.tool()
    def image_lsb_embed_text(
        file_path: str,
        output_path: str,
        text: str,
        password: Optional[str] = None,
    ) -> Dict[str, object]:
        """Hide UTF-8 text in an image using least-significant-bit embedding."""
        try:
            if not HAS_PIL:
                return err("image_lsb_embed_text requires Pillow")

            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)

            with Image.open(source) as image:
                working = image.convert("RGB")
                raw = bytearray(working.tobytes())
                message = text.encode("utf-8")
                if password:
                    message = bytes(
                        value ^ key
                        for value, key in zip(message, _keystream(password, len(message), b"steg-text"))
                    )

                payload = len(message).to_bytes(4, "big") + message
                bits = "".join(format(byte, "08b") for byte in payload)
                if len(bits) > len(raw):
                    return err("message is too large for this image")

                for index, bit in enumerate(bits):
                    raw[index] = (raw[index] & 0xFE) | int(bit)

                encoded = Image.frombytes("RGB", working.size, bytes(raw))
                encoded.save(target, format=_save_format_for_path(target, "PNG"))

            return ok(
                {
                    "file_path": str(source),
                    "output_path": str(target),
                    "message_bytes": len(message),
                    "capacity_bits": len(raw),
                }
            )
        except Exception as exc:
            return err(f"image_lsb_embed_text failed: {exc}")

    @mcp.tool()
    def image_lsb_extract_text(
        file_path: str,
        password: Optional[str] = None,
    ) -> Dict[str, object]:
        """Extract UTF-8 text from an image encoded with image_lsb_embed_text."""
        try:
            if not HAS_PIL:
                return err("image_lsb_extract_text requires Pillow")

            source = ensure_file(file_path)
            with Image.open(source) as image:
                raw = image.convert("RGB").tobytes()

            bit_stream = "".join(str(byte & 1) for byte in raw)
            length = int(bit_stream[:32], 2)
            message_bits = bit_stream[32 : 32 + (length * 8)]
            if len(message_bits) < length * 8:
                return err("embedded payload is incomplete")

            payload = bytes(
                int(message_bits[index : index + 8], 2)
                for index in range(0, len(message_bits), 8)
            )
            if password:
                payload = bytes(
                    value ^ key
                    for value, key in zip(payload, _keystream(password, len(payload), b"steg-text"))
                )

            return ok(
                {
                    "file_path": str(source),
                    "message_bytes": length,
                    "text": payload.decode("utf-8"),
                }
            )
        except Exception as exc:
            return err(f"image_lsb_extract_text failed: {exc}")
