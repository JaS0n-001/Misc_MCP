from __future__ import annotations

import hashlib
from decimal import Decimal
from typing import Dict, Literal

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, ok

try:
    from ecdsa import SECP256k1, SigningKey

    HAS_ECDSA = True
except Exception:
    SigningKey = None  # type: ignore[assignment]
    SECP256k1 = None  # type: ignore[assignment]
    HAS_ECDSA = False

try:
    from eth_utils import keccak, to_checksum_address

    HAS_ETH_UTILS = True
except Exception:
    keccak = None  # type: ignore[assignment]
    to_checksum_address = None  # type: ignore[assignment]
    HAS_ETH_UTILS = False

try:
    from web3 import Web3

    HAS_WEB3 = True
except Exception:
    Web3 = None  # type: ignore[assignment]
    HAS_WEB3 = False


_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {char: index for index, char in enumerate(_BASE58_ALPHABET)}


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "ecdsa": HAS_ECDSA,
        "eth_utils": HAS_ETH_UTILS,
        "web3": HAS_WEB3,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "blockchain_hash": True,
        "ethereum_checksum_address": HAS_ETH_UTILS or HAS_WEB3,
        "ethereum_unit_convert": HAS_WEB3,
        "ethereum_private_key_to_address": HAS_ECDSA and HAS_ETH_UTILS,
        "bitcoin_wif_encode": True,
        "bitcoin_wif_decode": True,
        "bitcoin_private_key_to_address": HAS_ECDSA,
    }


def _normalize_hex(value: str) -> str:
    normalized = value.strip().lower()
    if normalized.startswith("0x"):
        normalized = normalized[2:]
    if len(normalized) % 2 != 0:
        normalized = "0" + normalized
    return normalized


def _input_to_bytes(value: str, input_encoding: Literal["utf-8", "hex"]) -> bytes:
    if input_encoding == "hex":
        return bytes.fromhex(_normalize_hex(value))
    return value.encode("utf-8")


def _hash160(data: bytes) -> bytes:
    sha = hashlib.sha256(data).digest()
    try:
        ripe = hashlib.new("ripemd160")
    except ValueError as exc:
        raise RuntimeError("ripemd160 is unavailable in this Python build") from exc
    ripe.update(sha)
    return ripe.digest()


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _base58_encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    encoded = ""
    while number > 0:
        number, remainder = divmod(number, 58)
        encoded = _BASE58_ALPHABET[remainder] + encoded

    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return ("1" * leading_zeros) + (encoded or "")


def _base58_decode(value: str) -> bytes:
    number = 0
    for char in value.strip():
        if char not in _BASE58_INDEX:
            raise ValueError(f"invalid base58 character: {char}")
        number = (number * 58) + _BASE58_INDEX[char]

    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big")
    leading_ones = len(value) - len(value.lstrip("1"))
    return (b"\x00" * leading_ones) + decoded


def _base58check_encode(version: bytes, payload: bytes) -> str:
    body = version + payload
    checksum = _double_sha256(body)[:4]
    return _base58_encode(body + checksum)


def _base58check_decode(value: str) -> tuple[int, bytes]:
    raw = _base58_decode(value)
    if len(raw) < 5:
        raise ValueError("invalid base58check payload")
    body, checksum = raw[:-4], raw[-4:]
    expected = _double_sha256(body)[:4]
    if checksum != expected:
        raise ValueError("invalid base58check checksum")
    return body[0], body[1:]


def _private_key_bytes(private_key_hex: str) -> bytes:
    private_key = bytes.fromhex(_normalize_hex(private_key_hex))
    if len(private_key) != 32:
        raise ValueError("private key must be exactly 32 bytes")
    return private_key


def _public_key_from_private_key(private_key: bytes, compressed: bool) -> bytes:
    if not HAS_ECDSA:
        raise RuntimeError("ecdsa is unavailable")

    signing_key = SigningKey.from_string(private_key, curve=SECP256k1)
    verifying_key = signing_key.get_verifying_key()
    public_key = verifying_key.to_string()

    if not compressed:
        return b"\x04" + public_key

    x = public_key[:32]
    y = public_key[32:]
    prefix = b"\x02" if (y[-1] % 2 == 0) else b"\x03"
    return prefix + x


def register_blockchain_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def blockchain_hash(
        value: str,
        algorithm: Literal["sha256", "double_sha256", "ripemd160", "hash160", "keccak256"] = "sha256",
        input_encoding: Literal["utf-8", "hex"] = "utf-8",
    ) -> Dict[str, object]:
        """Hash blockchain-related data using common digest algorithms."""
        try:
            raw = _input_to_bytes(value, input_encoding)
            if algorithm == "sha256":
                digest = hashlib.sha256(raw).digest()
            elif algorithm == "double_sha256":
                digest = _double_sha256(raw)
            elif algorithm == "ripemd160":
                hasher = hashlib.new("ripemd160")
                hasher.update(raw)
                digest = hasher.digest()
            elif algorithm == "hash160":
                digest = _hash160(raw)
            else:
                if not HAS_ETH_UTILS:
                    return err("keccak256 requires eth_utils")
                digest = keccak(raw)

            return ok(
                {
                    "algorithm": algorithm,
                    "input_encoding": input_encoding,
                    "digest_hex": digest.hex(),
                    "digest_length": len(digest),
                }
            )
        except Exception as exc:
            return err(f"blockchain_hash failed: {exc}")

    @mcp.tool()
    def ethereum_checksum_address(address: str) -> Dict[str, object]:
        """Normalize an Ethereum address and return checksum metadata."""
        try:
            normalized = address.strip()
            if not normalized.startswith("0x"):
                normalized = "0x" + normalized

            if HAS_WEB3:
                checksum_address = Web3.to_checksum_address(normalized)
                is_address = Web3.is_address(normalized)
                is_checksum = Web3.is_checksum_address(checksum_address)
            elif HAS_ETH_UTILS:
                checksum_address = to_checksum_address(normalized)
                is_address = True
                is_checksum = checksum_address == normalized
            else:
                return err("ethereum_checksum_address requires web3 or eth_utils")

            return ok(
                {
                    "input": address,
                    "normalized": normalized.lower(),
                    "checksum_address": checksum_address,
                    "is_address": is_address,
                    "is_checksum_address": is_checksum,
                }
            )
        except Exception as exc:
            return err(f"ethereum_checksum_address failed: {exc}")

    @mcp.tool()
    def ethereum_unit_convert(
        value: str,
        from_unit: Literal["wei", "gwei", "ether"] = "ether",
        to_unit: Literal["wei", "gwei", "ether"] = "wei",
    ) -> Dict[str, object]:
        """Convert Ethereum values between wei, gwei, and ether."""
        try:
            if not HAS_WEB3:
                return err("ethereum_unit_convert requires web3")

            wei_value = Web3.to_wei(Decimal(value), from_unit)
            converted = Web3.from_wei(wei_value, to_unit)
            return ok(
                {
                    "value": value,
                    "from_unit": from_unit,
                    "to_unit": to_unit,
                    "result": str(converted),
                    "intermediate_wei": str(wei_value),
                }
            )
        except Exception as exc:
            return err(f"ethereum_unit_convert failed: {exc}")

    @mcp.tool()
    def ethereum_private_key_to_address(private_key_hex: str) -> Dict[str, object]:
        """Derive an Ethereum address from a secp256k1 private key."""
        try:
            if not (HAS_ECDSA and HAS_ETH_UTILS):
                return err("ethereum_private_key_to_address requires ecdsa and eth_utils")

            private_key = _private_key_bytes(private_key_hex)
            public_key = _public_key_from_private_key(private_key, compressed=False)[1:]
            address_bytes = keccak(public_key)[-20:]
            checksum_address = to_checksum_address("0x" + address_bytes.hex())
            return ok(
                {
                    "private_key_hex": private_key.hex(),
                    "public_key_hex": public_key.hex(),
                    "address": checksum_address,
                }
            )
        except Exception as exc:
            return err(f"ethereum_private_key_to_address failed: {exc}")

    @mcp.tool()
    def bitcoin_wif_encode(
        private_key_hex: str,
        compressed: bool = True,
        network: Literal["mainnet", "testnet"] = "mainnet",
    ) -> Dict[str, object]:
        """Encode a Bitcoin private key as WIF."""
        try:
            private_key = _private_key_bytes(private_key_hex)
            version = b"\x80" if network == "mainnet" else b"\xef"
            payload = private_key + (b"\x01" if compressed else b"")
            wif = _base58check_encode(version, payload)
            return ok(
                {
                    "network": network,
                    "compressed": compressed,
                    "private_key_hex": private_key.hex(),
                    "wif": wif,
                }
            )
        except Exception as exc:
            return err(f"bitcoin_wif_encode failed: {exc}")

    @mcp.tool()
    def bitcoin_wif_decode(wif: str) -> Dict[str, object]:
        """Decode a Bitcoin WIF string."""
        try:
            version, payload = _base58check_decode(wif)
            compressed = len(payload) == 33 and payload[-1] == 0x01
            private_key = payload[:-1] if compressed else payload
            if len(private_key) != 32:
                return err("decoded WIF did not contain a 32-byte private key")

            network = "mainnet" if version == 0x80 else "testnet" if version == 0xEF else "unknown"
            return ok(
                {
                    "wif": wif,
                    "network": network,
                    "compressed": compressed,
                    "private_key_hex": private_key.hex(),
                    "version_byte": version,
                }
            )
        except Exception as exc:
            return err(f"bitcoin_wif_decode failed: {exc}")

    @mcp.tool()
    def bitcoin_private_key_to_address(
        private_key_hex: str,
        compressed: bool = True,
        network: Literal["mainnet", "testnet"] = "mainnet",
    ) -> Dict[str, object]:
        """Derive a legacy P2PKH Bitcoin address from a private key."""
        try:
            if not HAS_ECDSA:
                return err("bitcoin_private_key_to_address requires ecdsa")

            private_key = _private_key_bytes(private_key_hex)
            public_key = _public_key_from_private_key(private_key, compressed=compressed)
            version = b"\x00" if network == "mainnet" else b"\x6f"
            address = _base58check_encode(version, _hash160(public_key))
            return ok(
                {
                    "network": network,
                    "compressed": compressed,
                    "private_key_hex": private_key.hex(),
                    "public_key_hex": public_key.hex(),
                    "address": address,
                }
            )
        except Exception as exc:
            return err(f"bitcoin_private_key_to_address failed: {exc}")
