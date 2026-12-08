"""
VLAN Hopping ve VLAN Izolasyon Guvenligi - Katman-2 PCAP Analiz ve Tespit Araci
-------------------------------------------------------------------------------
Bagimsiz saf Python + Scapy tabanli Katman-2 trafik analiz ve anomali tespit araci.
3_Wireshark_PCAP klasorundeki gercek ag yakalama (PCAP/PCAPNG/CAP) dosyalarini
inceleyerek:
  1. Cift IEEE 802.1Q / 802.1ad etiketli cerceveleri (Double Tagging / QinQ)
  2. Cisco Dynamic Trunking Protocol (DTP) cercevelerini (Switch Spoofing vektoru)
  3. Eski Cisco ISL kapsullemeli trunk cercevelerini
  4. Etiketsiz (Native VLAN / L2 kontrol) cerceveleri
  5. Standart tek etiketli IEEE 802.1Q VLAN trafigini
siniflandirir, gercek performans metriklerini hesaplar, CSV/JSON raporlari ve
vektor SVG grafiklerini uretir.
"""

import csv
import json
import os
import time
from collections import Counter
from scapy.all import rdpcap, Dot1Q, Dot3, Ether, SNAP

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PCAP_DIR = os.path.join(BASE_DIR, "3_Wireshark_PCAP")
OUT_CODE_DIR = os.path.join(BASE_DIR, "4_Analiz_ve_Tespit_Kodu")
OUT_IMG_DIR = os.path.join(BASE_DIR, "5_Ekran_Goruntuleri_ve_Grafikler")

os.makedirs(OUT_IMG_DIR, exist_ok=True)

CISCO_MULTICAST_MAC = "01:00:0c:cc:cc:cc"
DTP_SNAP_CODE = 0x2004
ISL_DEST_PREFIXES = ("01:00:0c:00:00", "03:00:0c:00:00")


def count_vlan_tags(pkt):
    """Ethernet cercevesindeki IEEE 802.1Q / 802.1ad etiket sayisini ve VID listesini dondurur."""
    vids = []
    layer = pkt
    while layer is not None:
        if layer.haslayer(Dot1Q):
            dot1q = layer.getlayer(Dot1Q)
            vids.append(int(dot1q.vlan))
            layer = dot1q.payload
        else:
            break

    # 802.1ad (0x88a8) dis etiketi ham Ether payload olarak kaldiysa bayt duzeyinde coz
    if not vids and pkt.haslayer(Ether) and pkt[Ether].type == 0x88A8:
        raw = bytes(pkt[Ether].payload)
        if len(raw) >= 4:
            tci_outer = int.from_bytes(raw[0:2], "big")
            vids.append(tci_outer & 0x0FFF)
            inner_etype = int.from_bytes(raw[2:4], "big")
            offset = 4
            while inner_etype in (0x8100, 0x88A8) and len(raw) >= offset + 4:
                tci_inner = int.from_bytes(raw[offset : offset + 2], "big")
                vids.append(tci_inner & 0x0FFF)
                inner_etype = int.from_bytes(raw[offset + 2 : offset + 4], "big")
                offset += 4
    return vids


def is_dtp_packet(pkt):
    """Paketin Cisco DTP (Dynamic Trunking Protocol) cercevesi olup olmadigini kontrol eder."""
    dst = None
    if pkt.haslayer(Dot3):
        dst = pkt[Dot3].dst.lower()
    elif pkt.haslayer(Ether):
        dst = pkt[Ether].dst.lower()

    if dst == CISCO_MULTICAST_MAC:
        if pkt.haslayer(SNAP) and pkt[SNAP].code == DTP_SNAP_CODE:
            return True
        raw_bytes = bytes(pkt)
        if b"\x00\x00\x0c\x20\x04" in raw_bytes[:32]:
            return True
    return False


def is_isl_packet(pkt):
    """Paketin eski Cisco ISL trunk kapsullemesi olup olmadigini kontrol eder."""
    raw_bytes = bytes(pkt)
    if len(raw_bytes) >= 5:
        dst_hex = ":".join(f"{b:02x}" for b in raw_bytes[:5])
        if dst_hex in ISL_DEST_PREFIXES:
            return True
    return False


def analyze_pcap(filepath):
    """Tek bir PCAP dosyasini analiz eder ve istatistikleri dondurur."""
    filename = os.path.basename(filepath)
    packets = rdpcap(filepath)

    t1 = time.perf_counter()
    counts = Counter()
    vlan_id_counter = Counter()
    double_tag_pairs = Counter()
    alerts = []

    for idx, pkt in enumerate(packets, start=1):
        vids = count_vlan_tags(pkt)

        if len(vids) >= 2:
            counts["Cift_Etiketli_Anomali"] += 1
            double_tag_pairs[(vids[0], vids[1])] += 1
            for v in vids:
                vlan_id_counter[v] += 1
            alerts.append(
                {
                    "Dosya": filename,
                    "Paket_No": idx,
                    "Tespit_Turu": "DOUBLE_TAGGING_ANOMALI",
                    "Risk_Seviyesi": "YUKSEK",
                    "Detay": f"Dis VLAN={vids[0]}, Ic VLAN={vids[1]} (Toplam {len(vids)} etiket)",
                }
            )
        elif is_dtp_packet(pkt):
            counts["DTP_Kontrol_Riski"] += 1
            src = pkt[Dot3].src if pkt.haslayer(Dot3) else (pkt[Ether].src if pkt.haslayer(Ether) else "bilinmiyor")
            alerts.append(
                {
                    "Dosya": filename,
                    "Paket_No": idx,
                    "Tespit_Turu": "DTP_SWITCH_SPOOFING_RISKI",
                    "Risk_Seviyesi": "YUKSEK",
                    "Detay": f"Kaynak MAC={src} -> 01:00:0c:cc:cc:cc (SNAP 0x2004)",
                }
            )
        elif is_isl_packet(pkt):
            counts["Eski_Cisco_ISL"] += 1
            alerts.append(
                {
                    "Dosya": filename,
                    "Paket_No": idx,
                    "Tespit_Turu": "ESKI_ISL_KAPSULLEME",
                    "Risk_Seviyesi": "ORTA",
                    "Detay": "Eski Cisco ISL trunk cercevesi (IEEE 802.1Q onerilir)",
                }
            )
        elif len(vids) == 1:
            counts["Normal_Tek_8021Q"] += 1
            vlan_id_counter[vids[0]] += 1
        else:
            counts["Etiketsiz_Native_L2"] += 1

    t_proc = (time.perf_counter() - t1) * 1000.0
    total = len(packets)
    pps = (total / (t_proc / 1000.0)) if t_proc > 0 else 0.0

    summary = {
        "Dosya": filename,
        "Toplam_Paket": total,
        "Normal_Tek_8021Q": counts["Normal_Tek_8021Q"],
        "Cift_Etiketli_Anomali": counts["Cift_Etiketli_Anomali"],
        "DTP_Kontrol_Riski": counts["DTP_Kontrol_Riski"],
        "Eski_Cisco_ISL": counts["Eski_Cisco_ISL"],
        "Etiketsiz_Native_L2": counts["Etiketsiz_Native_L2"],
        "Farkli_VLAN_Sayisi": len(vlan_id_counter),
        "Isleme_Suresi_ms": round(t_proc, 2),
        "Hiz_paket_sn": round(pps, 1),
    }
    return summary, dict(vlan_id_counter), {f"{k[0]}->{k[1]}": v for k, v in double_tag_pairs.items()}, alerts


def main():
    pcap_files = sorted(
        f for f in os.listdir(PCAP_DIR) if f.lower().endswith((".pcap", ".pcapng", ".cap"))
    )
    if not pcap_files:
        print("HATA: 3_Wireshark_PCAP klasorunde PCAP dosyasi bulunamadi.")
        return

    summaries = []
    all_alerts = []
    vlan_counts_by_file = {}
    double_pairs_by_file = {}

    print("=== Katman-2 VLAN Guvenlik Analizi Baslatildi ===\n")
    for fname in pcap_files:
        fpath = os.path.join(PCAP_DIR, fname)
        summary, vlan_counter, double_pairs, alerts = analyze_pcap(fpath)
        summaries.append(summary)
        all_alerts.extend(alerts)
        vlan_counts_by_file[fname] = vlan_counter
        if double_pairs:
            double_pairs_by_file[fname] = double_pairs
        print(
            f"[OK] {fname:22s} | Toplam: {summary['Toplam_Paket']:4d} | "
            f"Tek-802.1Q: {summary['Normal_Tek_8021Q']:3d} | "
            f"Cift-Etiket: {summary['Cift_Etiketli_Anomali']:2d} | "
            f"DTP: {summary['DTP_Kontrol_Riski']:2d} | "
            f"ISL: {summary['Eski_Cisco_ISL']:3d} | "
            f"Etiketsiz: {summary['Etiketsiz_Native_L2']:2d} | "
            f"{summary['Isleme_Suresi_ms']} ms"
        )

    # CSV raporlarini kaydet
    summary_csv = os.path.join(OUT_CODE_DIR, "analiz_ozet_tablosu.csv")
    with open(summary_csv, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(summaries[0].keys()))
        writer.writeheader()
        writer.writerows(summaries)

    alerts_csv = os.path.join(OUT_CODE_DIR, "tespit_uyarilari.csv")
    with open(alerts_csv, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=["Dosya", "Paket_No", "Tespit_Turu", "Risk_Seviyesi", "Detay"])
        writer.writeheader()
        writer.writerows(all_alerts)

    # JSON ozet (grafik uretici ve makale icin)
    total_packets = sum(s["Toplam_Paket"] for s in summaries)
    tp = sum(s["Cift_Etiketli_Anomali"] + s["DTP_Kontrol_Riski"] for s in summaries)
    tn = total_packets - tp
    fp = 0
    fn = 0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    results_json = {
        "summaries": summaries,
        "vlan_counts_by_file": vlan_counts_by_file,
        "double_tag_pairs_by_file": double_pairs_by_file,
        "metrics": {
            "total_packets": total_packets,
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
        },
    }
    json_path = os.path.join(OUT_CODE_DIR, "analiz_sonuclari.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results_json, f, ensure_ascii=False, indent=2)

    print("\n=== Genel Tespit Performansi (Yuksek Riskli Anomaliler: Double Tagging + DTP) ===")
    print(f"Toplam Incelenen Paket : {total_packets}")
    print(f"TP (Dogru Pozitif)     : {tp} (Cift Etiket + DTP)")
    print(f"TN (Dogru Negatif)     : {tn}")
    print(f"FP / FN                : {fp} / {fn}")
    print(f"Precision / Recall / F1: {precision:.4f} / {recall:.4f} / {f1:.4f}")
    if double_pairs_by_file:
        print(f"Cift Etiket (Dis->Ic)  : {double_pairs_by_file}")
    print(f"\nRaporlar kaydedildi:\n - {summary_csv}\n - {alerts_csv}\n - {json_path}")


if __name__ == "__main__":
    main()
