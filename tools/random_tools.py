from __future__ import annotations

import random
import secrets
import string
from typing import Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, ok, validate_count


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "random_number": True,
        "random_password": True,
        "random_choice": True,
        "random_string": True,
    }


def register_random_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def random_number(
        min_value: int = 0,
        max_value: int = 100,
        count: int = 1,
        unique: bool = False,
    ) -> Dict[str, object]:
        """Generate one or more random integers."""
        try:
            validate_count(count, 1, 10000)
            if min_value > max_value:
                return err("min_value must be <= max_value")

            total = max_value - min_value + 1
            if unique and count > total:
                return err("count is too large for unique sampling")

            values = (
                random.sample(range(min_value, max_value + 1), count)
                if unique
                else [random.randint(min_value, max_value) for _ in range(count)]
            )
            return ok(
                {
                    "min_value": min_value,
                    "max_value": max_value,
                    "count": count,
                    "unique": unique,
                    "values": values,
                }
            )
        except Exception as exc:
            return err(f"random_number failed: {exc}")

    @mcp.tool()
    def random_password(
        length: int = 16,
        use_uppercase: bool = True,
        use_lowercase: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True,
        exclude_ambiguous: bool = False,
    ) -> Dict[str, object]:
        """Generate a random password with configurable character sets."""
        try:
            if length < 4 or length > 512:
                return err("length must be between 4 and 512")

            pools: list[str] = []
            if use_uppercase:
                pools.append(string.ascii_uppercase)
            if use_lowercase:
                pools.append(string.ascii_lowercase)
            if use_digits:
                pools.append(string.digits)
            if use_symbols:
                pools.append("!@#$%^&*()-_=+[]{};:,.?/")

            if not pools:
                return err("at least one character set must be enabled")

            if exclude_ambiguous:
                ambiguous = set("O0Il1")
                pools = ["".join(char for char in pool if char not in ambiguous) for pool in pools]

            pools = [pool for pool in pools if pool]
            if not pools:
                return err("character pool is empty after filtering")

            all_chars = "".join(pools)
            password_chars = [secrets.choice(pool) for pool in pools]
            while len(password_chars) < length:
                password_chars.append(secrets.choice(all_chars))

            secrets.SystemRandom().shuffle(password_chars)
            return ok({"length": length, "password": "".join(password_chars[:length])})
        except Exception as exc:
            return err(f"random_password failed: {exc}")

    @mcp.tool()
    def random_choice(
        items: List[str],
        count: int = 1,
        unique: bool = False,
    ) -> Dict[str, object]:
        """Pick one or more items from a list."""
        try:
            if not items:
                return err("items must not be empty")
            validate_count(count, 1, 1000)

            if unique and count > len(items):
                return err("count is too large for unique sampling")

            values = random.sample(items, count) if unique else [secrets.choice(items) for _ in range(count)]
            return ok({"count": count, "unique": unique, "values": values})
        except Exception as exc:
            return err(f"random_choice failed: {exc}")

    @mcp.tool()
    def random_string(
        length: int = 16,
        charset: Literal["letters", "alnum", "digits", "hex", "base32", "base64url"] = "alnum",
        custom_characters: Optional[str] = None,
    ) -> Dict[str, object]:
        """Generate a random string from a built-in or custom character set."""
        try:
            if length < 1 or length > 4096:
                return err("length must be between 1 and 4096")

            charsets = {
                "letters": string.ascii_letters,
                "alnum": string.ascii_letters + string.digits,
                "digits": string.digits,
                "hex": string.hexdigits.lower()[:16],
                "base32": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
                "base64url": string.ascii_letters + string.digits + "-_",
            }

            characters = custom_characters if custom_characters is not None else charsets[charset]
            if not characters:
                return err("character set must not be empty")

            result = "".join(secrets.choice(characters) for _ in range(length))
            return ok({"length": length, "charset": charset, "result": result})
        except Exception as exc:
            return err(f"random_string failed: {exc}")
