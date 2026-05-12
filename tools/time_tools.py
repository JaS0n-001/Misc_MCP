from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from typing import Dict, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import (
    HAS_DATEUTIL,
    ToolRegistrationContext,
    ZoneInfo,
    err,
    missing_dependency,
    ok,
    parse_datetime,
    validate_count,
)

try:
    from croniter import croniter

    HAS_CRONITER = True
except Exception:
    croniter = None  # type: ignore[assignment]
    HAS_CRONITER = False


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "croniter": HAS_CRONITER,
        "dateutil": HAS_DATEUTIL,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "now": True,
        "time_convert": True,
        "cron_parse": HAS_CRONITER,
        "time_difference": True,
        "date_range": True,
    }


def _parse_date_value(value: str, from_tz: Optional[str]) -> date:
    parsed = parse_datetime(value, from_tz)
    return parsed.date()


def register_time_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def cron_parse(
        expression: str,
        base_time_iso: Optional[str] = None,
        count: int = 5,
        timezone_mode: Literal["utc", "local"] = "utc",
    ) -> Dict[str, object]:
        """Parse a cron expression and return upcoming trigger times."""
        try:
            if not HAS_CRONITER:
                return missing_dependency("cron_parse", "croniter", "Install `croniter` to enable this tool.")

            validate_count(count, 1, 50)
            if base_time_iso:
                base_time = parse_datetime(base_time_iso, None)
            else:
                base_time = datetime.now(timezone.utc) if timezone_mode == "utc" else datetime.now().astimezone()

            iterator = croniter(expression, base_time)
            next_times = [iterator.get_next(datetime).isoformat() for _ in range(count)]
            return ok({"expression": expression, "base_time": base_time.isoformat(), "next_times": next_times})
        except Exception as exc:
            return err(f"cron_parse failed: {exc}")

    @mcp.tool()
    def time_convert(
        value: str,
        input_kind: Literal["auto", "iso", "timestamp"] = "auto",
        from_tz: Optional[str] = None,
        to_tz: str = "UTC",
        output_kind: Literal["iso", "timestamp", "both"] = "both",
    ) -> Dict[str, object]:
        """Convert between timestamps, ISO strings, and timezones."""
        try:
            if input_kind == "timestamp" or (input_kind == "auto" and re.fullmatch(r"\d+(\.\d+)?", value)):
                parsed = datetime.fromtimestamp(float(value), tz=timezone.utc)
            else:
                parsed = parse_datetime(value, from_tz)

            target = parsed.astimezone(ZoneInfo(to_tz))
            payload: Dict[str, object] = {"timezone": to_tz}
            if output_kind in ("iso", "both"):
                payload["iso"] = target.isoformat()
            if output_kind in ("timestamp", "both"):
                payload["timestamp"] = target.timestamp()
            return ok(payload)
        except Exception as exc:
            return err(f"time_convert failed: {exc}")

    @mcp.tool()
    def time_difference(
        start: str,
        end: str,
        input_kind: Literal["auto", "iso", "timestamp"] = "auto",
        from_tz: Optional[str] = None,
        absolute: bool = False,
    ) -> Dict[str, object]:
        """Calculate the difference between two points in time."""
        try:
            if input_kind == "timestamp":
                start_dt = datetime.fromtimestamp(float(start), tz=timezone.utc)
                end_dt = datetime.fromtimestamp(float(end), tz=timezone.utc)
            elif input_kind == "auto" and re.fullmatch(r"\d+(\.\d+)?", start) and re.fullmatch(r"\d+(\.\d+)?", end):
                start_dt = datetime.fromtimestamp(float(start), tz=timezone.utc)
                end_dt = datetime.fromtimestamp(float(end), tz=timezone.utc)
            else:
                start_dt = parse_datetime(start, from_tz)
                end_dt = parse_datetime(end, from_tz)

            delta = end_dt - start_dt
            total_seconds = delta.total_seconds()
            if absolute:
                total_seconds = abs(total_seconds)

            sign = -1 if total_seconds < 0 else 1
            remainder = int(abs(total_seconds))
            days, remainder = divmod(remainder, 86400)
            hours, remainder = divmod(remainder, 3600)
            minutes, seconds = divmod(remainder, 60)

            return ok(
                {
                    "start": start_dt.isoformat(),
                    "end": end_dt.isoformat(),
                    "absolute": absolute,
                    "total_seconds": total_seconds,
                    "total_minutes": total_seconds / 60,
                    "total_hours": total_seconds / 3600,
                    "total_days": total_seconds / 86400,
                    "sign": sign,
                    "breakdown": {
                        "days": days,
                        "hours": hours,
                        "minutes": minutes,
                        "seconds": seconds,
                    },
                }
            )
        except Exception as exc:
            return err(f"time_difference failed: {exc}")

    @mcp.tool()
    def date_range(
        start: str,
        end: str,
        step_days: int = 1,
        from_tz: Optional[str] = None,
        output_format: str = "%Y-%m-%d",
        inclusive: bool = True,
    ) -> Dict[str, object]:
        """Generate a date range between two dates."""
        try:
            if step_days == 0:
                return err("step_days must not be 0")

            start_date = _parse_date_value(start, from_tz)
            end_date = _parse_date_value(end, from_tz)
            step = timedelta(days=step_days)

            dates: list[str] = []
            current = start_date
            if step_days > 0:
                comparator = (lambda a, b: a <= b) if inclusive else (lambda a, b: a < b)
            else:
                comparator = (lambda a, b: a >= b) if inclusive else (lambda a, b: a > b)

            while comparator(current, end_date):
                dates.append(current.strftime(output_format))
                current += step

            return ok(
                {
                    "start": start_date.isoformat(),
                    "end": end_date.isoformat(),
                    "step_days": step_days,
                    "count": len(dates),
                    "dates": dates,
                }
            )
        except Exception as exc:
            return err(f"date_range failed: {exc}")
