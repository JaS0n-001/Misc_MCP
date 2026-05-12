from __future__ import annotations

import base64
import json
import math
import urllib.parse
import urllib.request
from typing import Any, Dict, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, normalize_base64_padding, ok


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "rsa_small_e_attack": True,
        "rsa_common_factor_attack": True,
        "rsa_decrypt_with_factors": True,
        "rsa_factordb_query": True,
    }


def _parse_bigint(value: str, input_kind: Literal["auto", "int", "hex", "base64"]) -> int:
    cleaned = value.strip()
    if input_kind == "int":
        return int(cleaned, 10)
    if input_kind == "hex":
        return int(cleaned[2:] if cleaned.lower().startswith("0x") else cleaned, 16)
    if input_kind == "base64":
        return int.from_bytes(base64.b64decode(normalize_base64_padding(cleaned), validate=False), "big")

    if cleaned.lower().startswith("0x"):
        return int(cleaned[2:], 16)
    if cleaned.isdigit():
        return int(cleaned, 10)
    if all(char in "0123456789abcdefABCDEF" for char in cleaned) and len(cleaned) >= 2:
        return int(cleaned, 16)
    return int.from_bytes(base64.b64decode(normalize_base64_padding(cleaned), validate=False), "big")


def _int_to_views(value: int) -> Dict[str, Any]:
    if value < 0:
        raise ValueError("RSA values must be non-negative")
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    try:
        utf8 = raw.decode("utf-8")
    except Exception:
        utf8 = None
    try:
        latin1 = raw.decode("latin-1")
    except Exception:
        latin1 = None
    return {
        "int": str(value),
        "hex": raw.hex(),
        "base64": base64.b64encode(raw).decode("ascii"),
        "utf8": utf8,
        "latin1": latin1,
        "byte_length": len(raw),
    }


def _iroot(value: int, degree: int) -> tuple[int, bool]:
    if value < 0:
        raise ValueError("value must be >= 0")
    if degree <= 0:
        raise ValueError("degree must be > 0")
    if value in (0, 1):
        return value, True
    low = 0
    high = 1
    while pow(high, degree) <= value:
        high *= 2
    while low + 1 < high:
        mid = (low + high) // 2
        mid_pow = pow(mid, degree)
        if mid_pow == value:
            return mid, True
        if mid_pow < value:
            low = mid
        else:
            high = mid
    return low, pow(low, degree) == value


def _mod_inverse(value: int, modulus: int) -> int:
    try:
        return pow(value, -1, modulus)
    except TypeError:
        # Python fallback, kept for completeness.
        t, new_t = 0, 1
        r, new_r = modulus, value
        while new_r != 0:
            quotient = r // new_r
            t, new_t = new_t, t - quotient * new_t
            r, new_r = new_r, r - quotient * new_r
        if r != 1:
            raise ValueError("value is not invertible modulo modulus")
        return t % modulus


def register_rsa_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def rsa_small_e_attack(
        ciphertext: str,
        e: int,
        input_kind: Literal["auto", "int", "hex", "base64"] = "auto",
        modulus: Optional[str] = None,
        modulus_kind: Literal["auto", "int", "hex", "base64"] = "auto",
    ) -> Dict[str, object]:
        """Recover plaintext when RSA ciphertext satisfies m^e < n and no modular wrap occurred."""
        try:
            if e <= 1:
                return err("e must be > 1")
            c_value = _parse_bigint(ciphertext, input_kind)
            root, exact = _iroot(c_value, e)
            payload: Dict[str, object] = {
                "ciphertext": str(c_value),
                "e": e,
                "exact_root": exact,
                "plaintext": _int_to_views(root),
            }
            if modulus:
                n_value = _parse_bigint(modulus, modulus_kind)
                payload["modulus"] = str(n_value)
                payload["condition_m_pow_e_lt_n"] = pow(root, e) < n_value
            return ok(payload)
        except Exception as exc:
            return err(f"rsa_small_e_attack failed: {exc}")

    @mcp.tool()
    def rsa_common_factor_attack(
        n1: str,
        n2: str,
        e: int = 65537,
        c1: Optional[str] = None,
        c2: Optional[str] = None,
        input_kind: Literal["auto", "int", "hex", "base64"] = "auto",
    ) -> Dict[str, object]:
        """Factor two RSA moduli that share a prime, and optionally decrypt ciphertexts."""
        try:
            if e <= 1:
                return err("e must be > 1")
            n1_value = _parse_bigint(n1, input_kind)
            n2_value = _parse_bigint(n2, input_kind)
            shared = math.gcd(n1_value, n2_value)
            if shared <= 1:
                return err("n1 and n2 do not appear to share a non-trivial factor")

            q1 = n1_value // shared
            q2 = n2_value // shared
            phi1 = (shared - 1) * (q1 - 1)
            phi2 = (shared - 1) * (q2 - 1)
            d1 = _mod_inverse(e, phi1)
            d2 = _mod_inverse(e, phi2)

            payload: Dict[str, object] = {
                "shared_prime": str(shared),
                "factorization": {
                    "n1": {"p": str(shared), "q": str(q1)},
                    "n2": {"p": str(shared), "q": str(q2)},
                },
                "private_exponents": {"d1": str(d1), "d2": str(d2)},
            }

            if c1:
                c1_value = _parse_bigint(c1, input_kind)
                payload["plaintext1"] = _int_to_views(pow(c1_value, d1, n1_value))
            if c2:
                c2_value = _parse_bigint(c2, input_kind)
                payload["plaintext2"] = _int_to_views(pow(c2_value, d2, n2_value))

            return ok(payload)
        except Exception as exc:
            return err(f"rsa_common_factor_attack failed: {exc}")

    @mcp.tool()
    def rsa_decrypt_with_factors(
        ciphertext: str,
        p: str,
        q: str,
        e: int = 65537,
        input_kind: Literal["auto", "int", "hex", "base64"] = "auto",
    ) -> Dict[str, object]:
        """Decrypt RSA ciphertext directly when p, q, and e are known."""
        try:
            if e <= 1:
                return err("e must be > 1")
            p_value = _parse_bigint(p, input_kind)
            q_value = _parse_bigint(q, input_kind)
            c_value = _parse_bigint(ciphertext, input_kind)
            n_value = p_value * q_value
            phi = (p_value - 1) * (q_value - 1)
            d_value = _mod_inverse(e, phi)
            m_value = pow(c_value, d_value, n_value)
            return ok(
                {
                    "n": str(n_value),
                    "phi": str(phi),
                    "d": str(d_value),
                    "plaintext": _int_to_views(m_value),
                }
            )
        except Exception as exc:
            return err(f"rsa_decrypt_with_factors failed: {exc}")

    @mcp.tool()
    def rsa_factordb_query(
        modulus: str,
        input_kind: Literal["auto", "int", "hex", "base64"] = "auto",
        timeout_seconds: int = 15,
    ) -> Dict[str, object]:
        """Query FactorDB for a modulus factorization using its public API."""
        try:
            if timeout_seconds < 1 or timeout_seconds > 120:
                return err("timeout_seconds must be between 1 and 120")
            n_value = _parse_bigint(modulus, input_kind)
            url = f"http://factordb.com/api?query={urllib.parse.quote(str(n_value))}"
            with urllib.request.urlopen(url, timeout=timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8", errors="replace"))
            return ok(payload)
        except Exception as exc:
            return err(f"rsa_factordb_query failed: {exc}")
