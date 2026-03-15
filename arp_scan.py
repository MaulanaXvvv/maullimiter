"""
Scan LAN dengan ARP request untuk deteksi perangkat.
Mode: cepat (1 pass) atau dalam (multi-pass + jeda antar paket).
Butuh: Npcap, scapy, dan jalankan sebagai Administrator.
"""
import time
from scapy.all import ARP, Ether, srp
from scapy.config import conf

# Pakai Npcap di Windows (bukan Winpcap)
try:
    conf.use_pcap = True
except Exception:
    pass


def _get_iface_for_ip(ip):
    try:
        from scapy.all import get_if_list, get_if_addr
        for iface in get_if_list():
            try:
                if get_if_addr(iface) == ip:
                    return iface
            except Exception:
                continue
    except Exception:
        pass
    return None


def _merge_devices(existing, new_list):
    """Gabung hasil scan: existing + new, dedupe by IP (keep existing MAC)."""
    by_ip = {d["ip"]: d for d in existing}
    for d in new_list:
        by_ip[d["ip"]] = d
    return list(by_ip.values())


def scan_lan(subnet_cidr, timeout=5, iface=None, inter=0.03):
    """
    Satu pass scan subnet dengan ARP.
    inter = jeda (detik) antar paket supaya tidak flood, perangkat lambat tetap jawab.
    """
    target = f"{subnet_cidr}.0/24"
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
    try:
        ans, _ = srp(pkt, timeout=timeout, iface=iface, inter=inter, verbose=0)
    except PermissionError:
        return [], "Jalankan sebagai Administrator."
    except Exception as e:
        return [], str(e)
    return [{"ip": recv.psrc, "mac": recv.hwsrc} for _, recv in ans], None


def scan_lan_aggressive(subnet_cidr, iface=None, passes=3, timeout=6, inter=0.04, pause_between=1.2):
    """
    Scan lebih kuat: beberapa pass dengan timeout lebih lama dan jeda antar paket.
    Cocok untuk HP / perangkat yang reply lambat atau sering kena miss.
    """
    all_devices = []
    for r in range(passes):
        devices, err = scan_lan(subnet_cidr, timeout=timeout, iface=iface, inter=inter)
        if err:
            return [], err
        all_devices = _merge_devices(all_devices, devices)
        if r < passes - 1:
            time.sleep(pause_between)
    return all_devices, None


def scan_lan_directed(subnet_cidr, iface=None, timeout=2):
    """
    Scan per-IP: kirim ARP request satu per satu (tidak satu broadcast besar).
    Beberapa perangkat (mis. HP) lebih konsisten jawab saat dapat request ke IP-nya.
    Lebih lambat tapi sering nemu yang tadi kena miss.
    """
    base = subnet_cidr.split(".") if isinstance(subnet_cidr, str) else list(subnet_cidr)
    if len(base) == 3:
        prefix = ".".join(base)
    else:
        prefix = subnet_cidr
    devices = []
    # Batch 64 IP per srp agar tidak terlalu lama; 4 batch = 1–64, 65–128, 129–192, 193–254
    for start in range(1, 255, 64):
        end = min(start + 64, 255)
        ip_list = [f"{prefix}.{i}" for i in range(start, end)]
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip_list)
        try:
            ans, _ = srp(pkt, timeout=timeout, iface=iface, inter=0.05, verbose=0)
        except Exception:
            continue
        for _, recv in ans:
            devices.append({"ip": recv.psrc, "mac": recv.hwsrc})
    return devices, None


def scan_lan_with_gateway(gateway_ip, my_ip, timeout=2, mode="fast"):
    """
    Scan LAN; otomatis pakai interface yang punya my_ip.
    mode: "fast" = 1 pass cepat, "deep" = multi-pass + jeda (lebih banyak ketemu),
          "full" = deep + directed per batch (paling banyak, paling lambat).
    """
    if not gateway_ip or not my_ip:
        return [], "Tidak bisa dapat gateway/interface."
    base = ".".join(my_ip.split(".")[:3])
    iface = _get_iface_for_ip(my_ip)

    if mode == "fast":
        devices, err = scan_lan(base, timeout=3, iface=iface, inter=0.02)
    elif mode == "deep":
        devices, err = scan_lan_aggressive(
            base, iface=iface, passes=3, timeout=6, inter=0.04, pause_between=1.2
        )
    else:
        # full: aggressive lalu merge dengan directed
        devices, err = scan_lan_aggressive(
            base, iface=iface, passes=2, timeout=5, inter=0.04, pause_between=1.0
        )
        if err:
            return [], err
        directed, err2 = scan_lan_directed(base, iface=iface, timeout=3)
        if not err2:
            devices = _merge_devices(devices, directed)

    if err:
        return [], err

    # Urutkan by IP
    devices.sort(key=lambda d: _ip_sort_key(d["ip"]))

    # Pastikan gateway ada
    gw_in = any(d["ip"] == gateway_ip for d in devices)
    if not gw_in:
        devices.insert(0, {"ip": gateway_ip, "mac": "(gateway)", "is_gateway": True})
    else:
        for d in devices:
            if d["ip"] == gateway_ip:
                d["is_gateway"] = True
                break

    return devices, None


def _ip_sort_key(ip):
    """Sort IP 192.168.1.x by x."""
    try:
        parts = ip.split(".")
        return (int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]))
    except Exception:
        return (0, 0, 0, 0)
