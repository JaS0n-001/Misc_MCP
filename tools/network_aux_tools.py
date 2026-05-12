from __future__ import annotations

import ipaddress
import json
import socket
import urllib.parse
import urllib.request
from typing import Dict, Literal

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, ok


COMMON_MAC_VENDORS = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:15:5D": "Hyper-V",
    "3C:52:82": "Hewlett Packard",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi Trading",
    "F4:F5:E8": "Google",
    "FC:FB:FB": "Apple",
    "D8:96:95": "Apple",
    "00:1A:A0": "Cisco",
}


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "port_service_lookup": True,
        "ip_int_convert": True,
        "mac_vendor_lookup": True,
        "ip_geolocation_lookup": True,
    }


def register_network_aux_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def port_service_lookup(
        port: int,
        protocol: Literal["tcp", "udp"] = "tcp",
    ) -> Dict[str, object]:
        """Guess a common service name from a port number."""
        try:
            if not (0 <= port <= 65535):
                return err("port must be between 0 and 65535")
            service = None
            try:
                service = socket.getservbyport(port, protocol)
            except OSError:
                service = None
            return ok({"port": port, "protocol": protocol, "service": service})
        except Exception as exc:
            return err(f"port_service_lookup failed: {exc}")

    @mcp.tool()
    def ip_int_convert(
        value: str,
        mode: Literal["auto", "ip_to_int", "int_to_ip"] = "auto",
    ) -> Dict[str, object]:
        """Convert IPv4/IPv6 addresses to integers and back."""
        try:
            if mode == "auto":
                mode = "int_to_ip" if value.strip().isdigit() else "ip_to_int"
            if mode == "ip_to_int":
                address = ipaddress.ip_address(value.strip())
                return ok({"mode": mode, "version": address.version, "integer": int(address)})
            integer = int(value.strip(), 10)
            if integer <= 0xFFFFFFFF:
                address = ipaddress.IPv4Address(integer)
            else:
                address = ipaddress.IPv6Address(integer)
            return ok({"mode": mode, "version": address.version, "ip": str(address)})
        except Exception as exc:
            return err(f"ip_int_convert failed: {exc}")

    @mcp.tool()
    def mac_vendor_lookup(mac_address: str) -> Dict[str, object]:
        """Lookup a MAC/OUI prefix against a built-in vendor table."""
        try:
            cleaned = mac_address.strip().replace("-", ":").replace(".", "").upper()
            if "." in mac_address:
                cleaned = ":".join([cleaned[index : index + 2] for index in range(0, min(6, len(cleaned)), 2)])
            parts = [part.zfill(2) for part in cleaned.split(":") if part]
            if len(parts) < 3:
                return err("MAC address must provide at least 3 bytes")
            oui = ":".join(parts[:3])
            vendor = COMMON_MAC_VENDORS.get(oui)
            return ok({"mac_address": mac_address, "normalized_oui": oui, "vendor": vendor})
        except Exception as exc:
            return err(f"mac_vendor_lookup failed: {exc}")

    @mcp.tool()
    def ip_geolocation_lookup(ip_address_text: str, timeout_seconds: int = 10) -> Dict[str, object]:
        """Lookup IP geolocation and ASN details via a public JSON API."""
        try:
            if timeout_seconds < 1 or timeout_seconds > 120:
                return err("timeout_seconds must be between 1 and 120")
            address = ipaddress.ip_address(ip_address_text.strip())
            url = f"http://ip-api.com/json/{urllib.parse.quote(str(address))}?fields=status,message,country,regionName,city,isp,org,as,lat,lon,query"
            with urllib.request.urlopen(url, timeout=timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8", errors="replace"))
            return ok(payload)
        except Exception as exc:
            return err(f"ip_geolocation_lookup failed: {exc}")
