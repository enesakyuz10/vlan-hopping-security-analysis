================================================================================
VLAN HOPPING VE VLAN IZOLASYON GUVENLIGI - PROJE TESLIM PAKETI
================================================================================

KLASOR YAPISI:
--------------
1_Makale_Bildiri/
  - VLAN_Hopping_ve_VLAN_Izolasyon_Guvenligi_Makale.docx  : Ana akademik makale (Word)
  - VLAN_Hopping_ve_VLAN_Izolasyon_Guvenligi_Makale.pdf   : Ana akademik makale (PDF)

2_Cisco_Packet_Tracer/
  - 1_guvensiz_topoloji.pkt  : Senaryo 1 (DTP acik, Native VLAN 1, izinli 1-1005)
  - 2_guvenli_topoloji.pkt   : Senaryo 2 (Statik access/trunk, nonegotiate, Native VLAN 999,
                               Allowed 10,20, bos portlar shutdown + VLAN 888, port-security)

3_Wireshark_PCAP/
  - DTP.pcapng               : Wireshark Resmi SampleCaptures (2 Cisco DTP cercevesi)
  - pppoe-over-qinq.pcap     : Zeek Resmi Ag Izleri (86 cift etiketli 802.1Q/QinQ cercevesi)
  - vlan.cap                 : Wireshark Resmi SampleCaptures (395 paket, 10 VLAN)
  - isl-2-dot1q.cap          : Wireshark Resmi SampleCaptures (745 paket, ISL + 802.1Q)

4_Analiz_ve_Tespit_Kodu/
  - vlan_security_analyzer.py : Saf Python + Scapy tabanli Katman-2 PCAP analiz ve tespit araci
  - grafik_uretici.ps1        : JSON sonuclarindan yuksek cozunurluklu PNG grafik uretici
  - analiz_ozet_tablosu.csv   : PCAP bazli sayisal ozet tablosu
  - tespit_uyarilari.csv      : Tespit edilen tum yuksek/orta riskli uyarilar
  - analiz_sonuclari.json     : Tam yapilandirilmis analiz ciktisi

5_Ekran_Goruntuleri_ve_Grafikler/
  - 0_topoloji.png                    : Cisco Packet Tracer deney topolojisi
  - 1_sw1_guvensiz_trunk_dtp.png      : Senaryo 1 SW1 trunk/DTP ciktisi
  - 2_sw1_guvenli_sertlestirilmis.png : Senaryo 2 SW1 sertlestirilmis trunk/switchport ciktisi
  - 2b_sw1_vlan_brief.png             : Senaryo 2 SW1 show vlan brief ciktisi
  - 3_vlan_izolasyon_ping_testi.png   : VLAN 10 ici (%0 kayip) ve VLAN 10->20 (%100 engelleme) testi
  - grafik_1_paket_dagilimi.png       : PCAP dosyalarina gore paket siniflandirma grafigi
  - grafik_2_vlan_id_dagilimi.png     : vlan.cap VLAN ID dagilim grafigi
  - grafik_3_guvenlik_ozeti.png       : 1.228 pakette Katman-2 guvenlik analizi ozet grafigi

DENEYI TEKRAR CALISTIRMA:
-------------------------
1. Python 3 ve Scapy kurulu ortamda:
   python 4_Analiz_ve_Tespit_Kodu/vlan_security_analyzer.py
2. Grafikleri yeniden uretmek icin:
   powershell -ExecutionPolicy Bypass -File 4_Analiz_ve_Tespit_Kodu/grafik_uretici.ps1
3. Cisco Packet Tracer dosyalarini incelemek icin 2_Cisco_Packet_Tracer/ icindeki
   .pkt dosyalarini Cisco Packet Tracer ile aciniz.
4. PCAP dosyalarini Wireshark ile incelemek icin 3_Wireshark_PCAP/ icindeki dosyalari
   Wireshark'ta acip 'vlan', 'dtp', 'vlan.etype == 0x8100' filtrelerini uygulayabilirsiniz.
