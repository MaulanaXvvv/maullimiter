"""
NetCut-like: deteksi perangkat LAN + putus jaringan total.
Jalankan sebagai Administrator. Butuh Npcap terpasang.
"""
import sys
from network_info import get_gateway_and_interface
from arp_scan import scan_lan_with_gateway
from arp_cut import start_cut, stop_cut


def do_scan(gateway, my_ip, mode="deep"):
    """Scan LAN, return (devices, error). mode: fast, deep, full."""
    return scan_lan_with_gateway(gateway, my_ip, mode=mode)


def _ip_sort_key(ip):
    try:
        parts = ip.split(".")
        return (int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]))
    except Exception:
        return (0, 0, 0, 0)


def merge_persistent(previous_dict, new_list, gateway, my_ip):
    """
    Gabung hasil scan baru dengan daftar lama. Perangkat yang pernah terlihat
    tetap ada (pakai MAC terakhir), tidak hilang kalau tidak jawab di scan ini.
    """
    by_ip = dict(previous_dict)
    for d in new_list:
        by_ip[d["ip"]] = dict(d)
    # Pastikan gateway & kamu punya flag
    for ip in (gateway, my_ip):
        if ip in by_ip:
            if ip == gateway:
                by_ip[ip]["is_gateway"] = True
            if ip == my_ip:
                pass  # bisa tambah "is_me" kalau mau
    out = list(by_ip.values())
    out.sort(key=lambda d: _ip_sort_key(d.get("ip", "")))
    return out


def show_list(devices, gateway, my_ip, seen_this_scan=None):
    """Tampilkan daftar perangkat. seen_this_scan = set(ip) yang muncul di scan terakhir."""
    seen = seen_this_scan or set()
    print(f"\nDitemukan {len(devices)} perangkat (tetap dipakai sampai keluar):\n")
    print(f"  {'No':<4} {'IP':<16} {'MAC'}")
    print("  " + "-" * 50)
    for i, d in enumerate(devices, 1):
        gw = " (gateway)" if d.get("is_gateway") else ""
        me = " (kamu)" if d["ip"] == my_ip else ""
        cache = "" if d["ip"] in seen or d["ip"] == gateway or d["ip"] == my_ip else " (cache)"
        print(f"  {i:<4} {d['ip']:<16} {d['mac']}{gw}{me}{cache}")


def main():
    print("=" * 50)
    print("  NetCut-like — Deteksi & Putus Jaringan LAN")
    print("=" * 50)

    gateway, my_ip, subnet_base = get_gateway_and_interface()
    if not gateway:
        print("[ERROR] Tidak bisa mendeteksi gateway. Cek koneksi LAN dan Npcap.")
        sys.exit(1)
    print(f"Gateway: {gateway}  |  IP kamu: {my_ip}  |  Subnet: {subnet_base}")

    # Daftar perangkat persisten: sekali terlihat, tetap dipakai (MAC tidak ilang)
    persistent = {}  # ip -> {ip, mac, is_gateway?}
    scan_mode = "deep"
    last_scan_ips = set()

    while True:
        print("\n--- Mode scan ---")
        print("  1 = Cepat (sekitar 5 detik)")
        print("  2 = Dalam — disarankan, lebih banyak ketemu (HP dll)")
        print("  3 = Penuh — paling lama, maksimal perangkat")
        mode_in = input("  Pilih [2]: ").strip() or "2"
        if mode_in == "1":
            scan_mode = "fast"
            print("  [Scan cepat...]")
        elif mode_in == "3":
            scan_mode = "full"
            print("  [Scan penuh, mungkin 30–60 detik...]")
        else:
            scan_mode = "deep"
            print("  [Scan dalam...]")
        new_devices, err = do_scan(gateway, my_ip, mode=scan_mode)
        if err:
            print(f"[ERROR] {err}")
            sys.exit(1)
        last_scan_ips = {d["ip"] for d in new_devices}
        devices = merge_persistent(persistent, new_devices, gateway, my_ip)
        persistent = {d["ip"]: d for d in devices}
        if not devices:
            print("Tidak ada perangkat terdeteksi. Coba scan ulang (s) atau keluar (0).")
        else:
            show_list(devices, gateway, my_ip, seen_this_scan=last_scan_ips)

        cuttable = [d for d in devices if d["ip"] != gateway and d["ip"] != my_ip and d.get("mac") != "(gateway)"]
        if not cuttable:
            print("\nTidak ada perangkat yang bisa di-putus (selain gateway dan kamu).")

        print("\n--- Pilihan ---")
        print("  Nomor = PUTUS (bisa banyak: 2 4 6 atau 2,4,6)")
        print("  all   = PUTUS semua perangkat (kecuali gateway & kamu)")
        print("  s     = Scan ulang (daftar lama tetap dipakai)")
        print("  c     = Bersihkan daftar, lalu scan ulang")
        print("  0     = Keluar")
        choice = input("  Input: ").strip().lower()

        if choice in ("s", "scan", "r", "rescan"):
            continue
        if choice == "c" or choice == "clear":
            persistent.clear()
            last_scan_ips = set()
            print("  Daftar dibersihkan. Lakukan scan lagi.")
            continue
        if choice == "0" or choice == "q" or choice == "quit":
            return

        # Parse banyak nomor: "2 4 6" atau "2,4,6" atau "all"
        if choice == "all":
            indices = [i for i in range(1, len(devices) + 1) if devices[i - 1]["ip"] != gateway and devices[i - 1]["ip"] != my_ip and devices[i - 1].get("mac") != "(gateway)"]
        else:
            parts = choice.replace(",", " ").split()
            indices = []
            for p in parts:
                try:
                    n = int(p)
                    if 1 <= n <= len(devices):
                        indices.append(n)
                except ValueError:
                    pass
            indices = list(dict.fromkeys(indices))  # unik, urut

        if not indices:
            print("Input tidak valid. Contoh: 2 4 6 atau 2,4,6 atau all")
            continue

        gateway_device = next((d for d in devices if d.get("ip") == gateway), None)
        gateway_mac = (gateway_device.get("mac") or "") if gateway_device else ""
        if gateway_mac == "(gateway)":
            gateway_mac = ""

        cut_ips = []
        for num in indices:
            target = devices[num - 1]
            target_ip = target["ip"]
            target_mac = target.get("mac", "")
            if target_ip == gateway or target_ip == my_ip:
                print(f"  Lewat {target_ip} (gateway/kamu).")
                continue
            ok, err = start_cut(gateway, target_ip, target_mac, gateway_mac=gateway_mac)
            if err:
                print(f"  [{target_ip}] {err}")
            else:
                cut_ips.append(target_ip)
                print(f"  PUTUS: {target_ip}")

        if not cut_ips:
            continue
        print(f"\n>>> Jaringan PUTUS untuk {len(cut_ips)} perangkat. Tekan Enter untuk pulihkan semua.")
        input()
        for ip in cut_ips:
            stop_cut(ip)
        print(f">>> Semua dipulihkan: {', '.join(cut_ips)}")


if __name__ == "__main__":
    main()
