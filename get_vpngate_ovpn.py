import base64
import csv
import io
import os
import sys

import requests

VPNGATE_CSV_URL = "http://www.vpngate.net/api/iphone/"
OVPN_DIR = os.getenv("OVPN_DIR", "ovpn")
TOP_N = int(os.getenv("OVPN_TOP_N", "3"))


def main() -> None:
    resp = requests.get(VPNGATE_CSV_URL, timeout=20)
    resp.raise_for_status()

    # Buang baris komentar ("*vpn_servers") dan terminator ("*").
    lines = [line for line in resp.text.splitlines() if line and not line.startswith("*")]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))

    jp_servers = []
    for row in reader:
        if (row.get("CountryShort") or "").strip().upper() != "JP":
            continue
        b64_cfg = (row.get("OpenVPN_ConfigData_Base64") or "").strip()
        if not b64_cfg:
            continue
        try:
            score = int(row.get("Score") or 0)
        except ValueError:
            score = 0
        jp_servers.append((score, row.get("IP", ""), b64_cfg))

    if not jp_servers:
        print("Tidak ada server JP ditemukan di feed VPNGate.", file=sys.stderr)
        sys.exit(1)

    # Skor tertinggi dulu.
    jp_servers.sort(key=lambda x: x[0], reverse=True)

    os.makedirs(OVPN_DIR, exist_ok=True)
    # Bersihkan OVPN lama supaya jp1/jp2/jp3 selalu segar.
    for f in os.listdir(OVPN_DIR):
        if f.endswith(".ovpn"):
            os.remove(os.path.join(OVPN_DIR, f))

    saved = 0
    for score, ip, b64_cfg in jp_servers:
        if saved >= TOP_N:
            break
        try:
            content = base64.b64decode(b64_cfg).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if "remote " not in content:
            continue

        saved += 1
        path = os.path.join(OVPN_DIR, f"jp{saved}.ovpn")
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[{saved}] {path} ← {ip} (Score: {score})")

    if saved == 0:
        print("Tidak ada OVPN valid yang bisa disimpan.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()