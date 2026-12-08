# VLAN Hopping ve VLAN İzolasyon Güvenliği

**IEEE 802.1Q Çift Etiketleme (Double Tagging) ve Cisco DTP Switch Spoofing Vektörlerinin PCAP Analizi ve Anahtar Sertleştirmesi**

- **Yazar:** Muhammed Enes Akyüz (`2322120090`)
- **Kurum:** İstanbul Esenyurt Üniversitesi — Bilgisayar Mühendisliği Bölümü
- **Ders:** Siber Güvenlik Proje Makalesi

---

## Proje Özeti

Bu çalışma, Katman-2 ağ segmentasyonunu hedef alan iki temel VLAN Hopping vektörünü (**Switch Spoofing / DTP** ve **IEEE 802.1Q Double Tagging**) hem **proaktif anahtar sertleştirmesi** (Cisco Packet Tracer) hem de **pasif paket düzeyinde tespit** (Wireshark + Python/Scapy) yaklaşımlarıyla deneysel olarak incelemektedir.

### Temel Deneysel Bulgular

1. **Cisco Packet Tracer Sertleştirme (Catalyst 2960):**
   - **Güvensiz Varsayılan Yapılandırma:** DTP açık (`dynamic desirable/auto`), `Native VLAN 1`, izinli `VLAN 1–1005`.
   - **Sertleştirilmiş Yapılandırma:** Statik access/trunk portları, `switchport nonegotiate`, özel `Native VLAN 999`, yalnızca izinli `VLAN 10,20`, kullanılmayan portlarda `shutdown` + kara delik `VLAN 888` ve `port-security`.
   - **İzolasyon Doğrulaması (ICMP Ping):** VLAN 10 içi `%0` paket kaybı (`<1 ms`), VLAN 10 → VLAN 20 arası `%100` engelleme.

2. **Gerçek PCAP Veri Seti Analizi (`n = 1.228` Paket):**

| PCAP Dosyası | Kaynak | Toplam | Tek 802.1Q | Çift Etiket | Cisco DTP | Eski ISL | Etiketsiz | Süre (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `DTP.pcapng` | Wireshark SampleCaptures | 2 | 0 | 0 | **2** | 0 | 0 | 0,08 |
| `pppoe-over-qinq.pcap` | Zeek Resmi Ağ İzleri | 86 | 0 | **86** (`3704→2474`) | 0 | 0 | 0 | 0,73 |
| `vlan.cap` | Wireshark SampleCaptures | 395 | 389 | 0 | 0 | 0 | 6 | 5,42 |
| `isl-2-dot1q.cap` | Wireshark SampleCaptures | 745 | 297 | 0 | 0 | 381 | 67 | 9,30 |
| **TOPLAM** | — | **1.228** | **686** | **86** | **2** | **381** | **73** | **15,53** |

- **Yüksek Riskli Anomali Tespiti (Double Tagging + DTP):** `Precision = 1.0000` | `Recall = 1.0000` | `F1-Score = 1.0000` (`TP = 88`, `TN = 1.140`, `FP = 0`, `FN = 0`).

---

## Görsel Bulgular

### Deneysel Ağ Topolojisi (Cisco Packet Tracer)
![Deneysel Ağ Topolojisi](5_Ekran_Goruntuleri_ve_Grafikler/0_topoloji.png)

### PCAP Paket Sınıflandırma Dağılımı
![PCAP Paket Sınıflandırması](5_Ekran_Goruntuleri_ve_Grafikler/grafik_1_paket_dagilimi.png)

### Katman-2 Güvenlik Analizi Özeti
![Güvenlik Analizi Özeti](5_Ekran_Goruntuleri_ve_Grafikler/grafik_3_guvenlik_ozeti.png)

---

## Klasör Yapısı

```text
VLAN_Hopping_Proje/
├── 1_Makale_Bildiri/
│   ├── VLAN_Hopping_ve_VLAN_Izolasyon_Guvenligi_Makale.docx
│   └── VLAN_Hopping_ve_VLAN_Izolasyon_Guvenligi_Makale.pdf
├── 2_Cisco_Packet_Tracer/
│   ├── 1_guvensiz_topoloji.pkt
│   └── 2_guvenli_topoloji.pkt
├── 3_Wireshark_PCAP/
│   ├── DTP.pcapng
│   ├── pppoe-over-qinq.pcap
│   ├── vlan.cap
│   └── isl-2-dot1q.cap
├── 4_Analiz_ve_Tespit_Kodu/
│   ├── vlan_security_analyzer.py
│   ├── grafik_uretici.ps1
│   ├── analiz_ozet_tablosu.csv
│   ├── tespit_uyarilari.csv
│   └── analiz_sonuclari.json
└── 5_Ekran_Goruntuleri_ve_Grafikler/
    ├── 0_topoloji.png
    ├── 1_sw1_guvensiz_trunk_dtp.png
    ├── 2_sw1_guvenli_sertlestirilmis.png
    ├── 2b_sw1_vlan_brief.png
    ├── 3_vlan_izolasyon_ping_testi.png
    ├── grafik_1_paket_dagilimi.png
    ├── grafik_2_vlan_id_dagilimi.png
    └── grafik_3_guvenlik_ozeti.png
```

---

## Deneyin Tekrar Çalıştırılması

### 1. Python PCAP Analiz ve Tespit Aracı
```bash
pip install scapy
python 4_Analiz_ve_Tespit_Kodu/vlan_security_analyzer.py
```

### 2. Grafiklerin Yeniden Üretilmesi (Windows PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File 4_Analiz_ve_Tespit_Kodu/grafik_uretici.ps1
```

### 3. Cisco Packet Tracer ve Wireshark İncelemesi
- `2_Cisco_Packet_Tracer/` içindeki `.pkt` dosyalarını **Cisco Packet Tracer** ile açabilirsiniz.
- `3_Wireshark_PCAP/` içindeki dosyaları **Wireshark** ile açıp `vlan`, `dtp` ve `vlan.etype == 0x8100` görüntüleme filtreleriyle inceleyebilirsiniz.
