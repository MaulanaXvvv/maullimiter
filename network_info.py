"""
Info jaringan: gateway, interface, subnet.
Butuh Npcap terpasang di Windows.
"""
import socket
import subprocess
import re


def get_gateway_and_interface():
    """Ambil IP gateway dan nama interface untuk subnet aktif (Windows)."""
    try:
        out = subprocess.check_output(
            ["route", "print", "0.0.0.0"],
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except Exception:
        return None, None, None

    # Cari baris dengan gateway (bukan 0.0.0.0)
    lines = out.splitlines()
    gateway = None
    interface_ip = None

    for i, line in enumerate(lines):
        # Format: 0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.100  ...
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            g = parts[2]
            if g != "0.0.0.0" and _is_ip(g):
                gateway = g
                if _is_ip(parts[3]):
                    interface_ip = parts[3]
                break

    if not gateway or not interface_ip:
        return None, None, None

    # Subnet dari interface (misal 192.168.1.0/24)
    parts = interface_ip.rsplit(".", 1)
    if len(parts) == 2:
        subnet_base = parts[0] + ".0"
    else:
        subnet_base = interface_ip

    return gateway, interface_ip, subnet_base


def _is_ip(s):
    try:
        parts = s.split(".")
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    except Exception:
        return False


def get_subnet_cidr(subnet_base="192.168.1.0"):
    """Return prefix seperti 192.168.1 untuk scan 1-254."""
    parts = subnet_base.split(".")
    if len(parts) == 4 and parts[3] == "0":
        return ".".join(parts[:3])
    return subnet_base.rsplit(".", 1)[0] if "." in subnet_base else subnet_base
