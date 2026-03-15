# Maullimiter — Deteksi & Putus Jaringan LAN

Deteksi semua perangkat yang terhubung ke LAN kamu dan putus jaringan mereka (ARP spoofing).

## Persyaratan

- **Windows** dengan **Npcap** sudah terpasang ([download Npcap](https://npcap.com/#download))
- **Python 3.8+**
- **Jalankan sebagai Administrator** (wajib untuk kirim paket ARP)

## Instalasi

```bash
cd d:\xampp\htdocs\netcut2
pip install -r requirements.txt
```

## Cara pakai

1. Buka **PowerShell atau CMD sebagai Administrator**.
2. Jalankan:

```bash
python main.py
```

3. Program akan:
   - Mendeteksi gateway dan IP kamu
   - **Scan LAN** (ARP) dan menampilkan daftar perangkat (IP + MAC)
   - Meminta nomor perangkat yang mau di-**putus**
   - Mengirim ARP palsu ke target sehingga **jaringan mereka putus total**
   - Setelah kamu tekan Enter, perangkat target akan **dipulihkan**

## Struktur project

- `network_info.py` — deteksi gateway, interface, subnet
- `arp_scan.py` — scan LAN (deteksi perangkat)
- `arp_cut.py` — putus jaringan target (ARP spoofing)
- `main.py` — CLI utama

## Catatan

- Hanya gunakan di jaringan yang kamu kuasai (misalnya LAN rumah/kantor).
- Memutus perangkat = mereka kehilangan koneksi internet/LAN sampai kamu pulihkan atau sampai mereka reboot/refresh ARP cache.
