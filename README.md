# NETW-PWN

```
███╗   ██╗███████╗████████╗██╗    ██╗      ██████╗ ██╗    ██╗███╗   ██╗
████╗  ██║██╔════╝╚══██╔══╝██║    ██║      ██╔══██╗██║    ██║████╗  ██║
██╔██╗ ██║█████╗     ██║   ██║ █╗ ██║█████╗██████╔╝██║ █╗ ██║██╔██╗ ██║
██║╚██╗██║██╔══╝     ██║   ██║███╗██║╚════╝██╔═══╝ ██║███╗██║██║╚██╗██║
██║ ╚████║███████╗   ██║   ╚███╔███╔╝      ██║     ╚███╔███╔╝██║ ╚████║
╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚══╝╚══╝       ╚═╝      ╚══╝╚══╝ ╚═╝  ╚═══╝
```

**Cyberpunk Ag Saldiri Araci** — Deneysel guvenlik test platformu

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20WSL2-00ff41" alt="Platform">
  <img src="https://img.shields.io/badge/license-MIT-brightgreen" alt="License">
  <img src="https://img.shields.io/badge/protocol-18-ff00ff" alt="Protocols">
  <img src="https://img.shields.io/badge/commands-9-00ffff" alt="Commands">
</p>

---

## ⚠️ YASAL UYARI

**Bu arac yalnizca egitim, arastirma ve yetkili guvenlik testleri icindir.**

- Kendi sistemleriniz disinda veya yazili izin almadan kullanmayin.
- Yetkisiz aglara, sistemlere veya cihazlara karsi kullanilmasi yasa disidir.
- Bu aracin kullanimiyla ilgili tum yasal sorumluluk kullaniciya aittir.
- Gelistirici, bu yazilimin kotuye kullanimi veya yasa disi amaclarla kullanilmasindan sorumlu tutulamaz.

**Kullanmadan once hedef sistem uzerinde yetkiniz oldugundan emin olun.**

---

## Ozellikler

### Saldiri Motoru
- **18 protokol** — SSH, FTP, Telnet, HTTP/S, SMB, RDP, MySQL, PostgreSQL, Redis, MongoDB, VNC, SMTP, POP3, IMAP, LDAP, SNMP
- **Plugin mimarisi** — `protocols/` paketi, BaseProtocolHandler, yeni protokol eklemek tek dosya
- **Queue-based worker pool** — Sabit bellek kullanimi, 1M+ wordlist'te RAM patlamasi olmaz
- **Kaldigi yerden devam** — `--resume` ile yarida kalan saldiriya devam, otomatik indeks kaydi
- **Anlik SQLite kayit** — Bulunan her kimlik aninda veritabanina yazilir, elektrik kesintisinde veri kaybi olmaz
- **Coklu hedef kuyrugu** — `--target-file` ile dosyadaki tum hedeflere sırayla saldiri
- **Bagimlilik kontrolu** — Eksik kutuphane varsa saldiri baslamadan uyari, 10.000'lik bos donguler onlenir
- **Event-driven mimari** — AttackEvent/EventBus, UI motordan bagimsiz, yeni dinleyici tek satir

### Anonimlik ve Kamuflaj
- **SOCKS5/TOR proxy** — `--proxy socks5://127.0.0.1:9050` tum trafigi Tor uzerinden yonlendirir
- **HTTP proxy** — `--proxy http://proxy:8080` kurumsal proxy destegi
- **MAC spoofing** — Linux: `ip link`, Windows: registry; rastgele/manuel/restore

### Parola Mutasyon Motoru
- **Hashcat tarzi kurallar** — Leetspeak (`admin`→`4dm1n`), yil ekleme, ozel karakter, capitalize
- **Firma odakli** — `--company "Acme"` → `Acme2026!`, `acmeAdmin#`, `4cm3@2026`
- **Dinamik** — 1 kelime → 85+ variant, wordlist ile birlestirilebilir

### WiFi
- **Canli WiFi tarama** — Windows: `netsh wlan`, Linux: `nmcli`/`iwlist`
- **WiFi brute force** — WPA2-PSK parola denemesi (XML profil + baglanti kontrolu)
- **WiFi deauth saldirisi** — scapy ile deauth paketleri + WPA handshake yakalama
- **Interaktif WiFi menusu** — Tarama sonrasi numara ile ag secimi, dogrudan brute force baslatma

### Port Tarama ve Kesif
- **Async port tarama** — 200+ eszamanli baglanti, 21 servis otomatik tespit
- **Banner grabbing** — TCP banner'dan gercek servis/versiyon (SSH-2.0-OpenSSH_8.2)
- **CVE veritabani** — 40+ CVE kaydi, eski surumler icin otomatik uyari
- **CIDR/subnet desteği** — `192.168.1.0/24` tarzi alt ag taramasi + host discovery
- **Tarama gecmisi** — SQLite'a kayit, `gecmis` komutu ile gecmisi sorgulama

### Dagıtık Saldırı (Cluster)
- **Master-Worker mimarisi** — TCP tabanli, master is dagitir, worker'lar saldirir
- **Coklu makine** — Farkli IP'lerden eszamanli saldiri, bant genisligi katlanir

### Arayuz ve Raporlama
- **Cyberpunk TUI** — Rich ile neon yesil/cyan/magenta canli dashboard
- **HTML rapor** — Cyberpunk temali, tablolu, ozet istatistikli
- **Coklu cikti** — JSON, TXT, CSV formatlari
- **Debug modu** — `--debug` ile tum hatalar log dosyasina
- **Config dosyasi** — `~/.config/netw-pwn/config.json` ile kalici ayarlar
- **CTRL+C** — Graceful shutdown, bulunan kimlikler kaydedilir
- **WSL destegi** — Linux native dosya sisteminde sorunsuz calisir

---

## Kurulum

```bash
git clone https://github.com/user/netw-pwn.git
cd netw-pwn

# Linux / WSL
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Windows
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### WSL (tavsiye edilen)

```bash
wsl -d Ubuntu
cd ~/netw-pwn
source .venv/bin/activate
```

> WiFi ve MAC spoofing ozellikleri WSL'de calismaz. Bu komutlari Windows tarafinda calistirin.

---

## Kullanim

### Ag brute force

```bash
# Tekil kimlik denemesi
python main.py saldir 192.168.1.1 -p ssh -u admin -w password123

# Wordlist ile brute force
python main.py saldir 10.0.0.1 -p ssh,ftp,mysql -U users.txt -P passwords.txt -t 30

# Combo dosya (kullanici:parola)
python main.py saldir target.com -p http -C combos.txt -o sonuc.json -f json

# Tum protokoller
python main.py saldir 192.168.1.1 -p all -U users.txt -P pass.txt -t 50 --timeout 5

# SQLite anlik kayit + kaldigi yerden devam
python main.py saldir 10.0.0.1 -p ssh -U users.txt -P pass.txt --db sonuclar.db --resume

# Coklu hedef kuyrugu
python main.py saldir DUMMY -T targets.txt -p ssh -U users.txt -P pass.txt

# TOR / SOCKS5 proxy uzerinden anonim saldiri
python main.py saldir 10.0.0.1 -p ssh -U users.txt -P pass.txt --proxy socks5://127.0.0.1:9050

# Parola mutasyonu (1 kelime -> 85+ variant)
python main.py saldir target.com -p http -u admin -w "Firma" --mutate --company "Firma"

# Debug modu + config dosyasi
python main.py saldir 10.0.0.1 -p all -U users.txt -P pass.txt --debug --config ~/pentest.json
```

### Port tarama

```bash
# Tek hedef, belirli portlar
python main.py port-tara 192.168.1.1 --ports 22,80,443,3306,8080

# En yaygin 25 port
python main.py port-tara 192.168.1.1 --top 25

# CIDR subnet taramasi + host discovery
python main.py port-tara 192.168.1.0/24 --top 50 -t 300

# Buyuk subnet (host discovery atlanarak)
python main.py port-tara 10.0.0.0/16 --ports 22,80,443 --no-ping

# Sonuclari veritabanina kaydet
python main.py port-tara 192.168.1.0/24 --top 100 --db scans.db
```

### Tarama gecmisi

```bash
# Tum gecmisi listele
python main.py gecmis

# Belirli bir host'un gecmisi
python main.py gecmis --host 192.168.1.5

# Farkli veritabani ile
python main.py gecmis --db scans.db
```

### WiFi tarama

```bash
# Canli tarama (sonsuz dongu)
python main.py wifi-tara

# Tek seferlik
python main.py wifi-tara -c 1

# 2 saniye aralikla 5 defa
python main.py wifi-tara -r 2 -c 5
```

### WiFi brute force

```bash
# Tek parola
python main.py wifi-saldir "FiberHGW_TP17AC" -w "parola123"

# Wordlist ile
python main.py wifi-saldir "TurkTelekom" -P wpa_wordlist.txt -b "aa:bb:cc:dd:ee:ff" -o bulunan.json
```

### Interaktif WiFi menusu

```bash
# Aglari listele, numara sec, wordlist gir, dogrudan saldir
python main.py wifi-menu
```

### MAC spoofing

```bash
# Arayuzleri listele
python main.py mac-degistir --list

# Rastgele MAC ata
python main.py mac-degistir wlan0

# Belirli MAC ata
python main.py mac-degistir Ethernet0 --mac aa:bb:cc:dd:ee:ff

# Orijinal MAC'e dondur
python main.py mac-degistir wlan0 --restore
```

### Dagıtık saldiri (Cluster)

```bash
# Master (ana sunucu — is dagitir)
python main.py cluster-master -p 9000 -P wordlist.txt

# Worker (farkli makinelerde — saldiriyi yapar)
python main.py cluster-worker -c master-ip:9000 -t 10.0.0.1:22 -p ssh
python main.py cluster-worker -c master-ip:9000 -t 10.0.0.1:3306 -p mysql
```

### Protokolleri listele

```bash
python main.py saldir --list
```

---

## CLI Argumanlari

### `saldir` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `TARGET` | (zorunlu) | | Hedef IP veya sunucu adi |
| `-p, --protocol` | | `all` | Protokol adi veya `all` |
| `--port` | | protokol varsayilani | Ozel port |
| `-u, --username` | | | Tekil kullanici |
| `-w, --password` | | | Tekil parola |
| `-U, --userlist` | | | Kullanici wordlist dosyasi |
| `-P, --passlist` | | | Parola wordlist dosyasi |
| `-C, --combo` | | | kullanici:parola combo dosyasi |
| `-T, --target-file` | | | Coklu hedef dosyasi (host:port) |
| `-t, --threads` | | `50` | Maksimum eszamanli baglanti |
| `--timeout` | | `10` | Baglanti timeout (saniye) |
| `-r, --retries` | | `2` | Kimlik basina tekrar |
| `--rate-limit` | | `0` | Denemeler arasi bekleme |
| `--resume` | | | Kaldigi yerden devam et |
| `--db` | | `netw_pwn_results.db` | SQLite veritabani yolu |
| `--proxy` | | | Proxy URL (socks5://127.0.0.1:9050) |
| `--mutate` | | | Parola mutasyon motorunu aktif et |
| `--company` | | | Mutasyon icin firma adi |
| `--debug` | | | Detayli hata loglamasi |
| `--config` | | | Yapilandirma dosyasi yolu |
| `-o, --output` | | | Cikti dosyasi |
| `-f, --format` | | `json` | Cikti formati: txt, json, csv |
| `--no-banner` | | | Banner gizle |
| `--list` | | | Protokol listele |

### `port-tara` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `TARGET` | (zorunlu) | | Hedef IP, CIDR blogu veya sunucu adi |
| `--ports` | | tum bilinenler | Port listesi (22,80,443 veya 1-1000) |
| `--top` | | `0` (hepsi) | En yaygin N portu tara |
| `--timeout` | | `2.0` | Port basina timeout (saniye) |
| `-t, --threads` | | `200` | Eszamanli tarama sayisi |
| `--no-ping` | | | Host discovery atla |
| `--db` | | | Sonuclari SQLite'a kaydet |

### `wifi-tara` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `-r, --refresh` | | `3` | Yenileme araligi (saniye) |
| `-c, --count` | | `0` | Tarama sayisi (0 = sonsuz) |

### `wifi-saldir` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `SSID` | (zorunlu) | | Hedef WiFi SSID |
| `-w, --password` | | | Tekil parola |
| `-P, --passlist` | | | Parola wordlist dosyasi |
| `-b, --bssid` | | | Hedef BSSID |
| `--timeout` | | `12` | Baglanti timeout (saniye) |
| `-o, --output` | | | Cikti dosyasi |

### `wifi-menu` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `-c, --count` | | `1` | Kac defa taransin |

### `mac-degistir` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `INTERFACE` | (zorunlu) | | Ag arayuzu adi |
| `--mac` | | rastgele | Yeni MAC adresi |
| `--restore` | | | Orijinal MAC'e dondur |
| `--list, -l` | | | Arayuzleri listele |

### `gecmis` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `--host, -h` | | | Hedef IP'ye gore filtrele |
| `--db` | | `netw_pwn_results.db` | SQLite veritabani yolu |

### `cluster-master` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `--port, -p` | | `9000` | Master portu |
| `--host, -h` | | `0.0.0.0` | Master bind adresi |
| `-P, --passlist` | | | Paylastirilacak parola listesi |

### `cluster-worker` komutu

| Arguman | Kisayol | Varsayilan | Aciklama |
|---------|---------|-----------|----------|
| `--connect, -c` | (zorunlu) | | Master adresi (192.168.1.5:9000) |
| `--target, -t` | (zorunlu) | | Saldiri hedefi (host:port) |
| `-p, --protocol` | | `ssh` | Protokol |
| `--timeout` | | `10.0` | Timeout (saniye) |

---

## Mimarisi

```
netw-pwn/
├── main.py          # Sade giris noktasi (27 satir) — 11 komutu import + register
├── cli/             # CLI komut modulleri
│   ├── attack.py    # saldir komutu (202 satir)
│   ├── wifi_cmd.py  # wifi-tara, wifi-saldir, wifi-menu
│   ├── scan.py      # port-tara, gecmis
│   ├── mac_cmd.py   # mac-degistir
│   ├── deauth.py    # wifi-deauth
│   ├── rapor_cmd.py # rapor
│   └── cluster_cmd.py # cluster-master, cluster-worker
├── ui/              # Rich terminal panel builder'lari
│   └── views.py     # build_* panel fonksiyonlari + UI sabitleri
├── engine.py        # Queue-worker pool, EventBus, retry, stats, resume
├── protocols/       # Plugin mimarisi — 18 protokol
│   ├── base.py      # BaseProtocolHandler (soyut taban sinif)
│   └── ssh.py ftp.py telnet.py http.py smb.py rdp.py ...
├── wifi/            # WiFi Strategy Pattern (OS bagimsiz)
│   ├── __init__.py  # Factory — OS'e gore dogru strateji
│   ├── base.py      # Ortak tipler (WifiNetwork, _run)
│   ├── windows.py   # Windows: netsh tarama + XML brute force
│   └── linux.py     # Linux: nmcli/iwlist tarama + nmcli brute force
├── scanner.py       # Async port tarayici, CIDR, host discovery, banner grabbing
├── storage.py       # SQLite + ResultRepository (abstract) + scans gecmisi
├── wifi_deauth.py   # WiFi deauth + handshake yakalama (scapy)
├── mac_spoof.py     # MAC spoofing (cross-platform)
├── mutation.py      # Parola mutasyon motoru
├── proxy.py         # SOCKS4/SOCKS5/HTTP proxy
├── cluster.py       # Master-Worker dagitik saldiri mimarisi
├── report.py        # Cyberpunk HTML rapor uretici
├── cve_db.py        # Yerel CVE veritabani (40+ kayit)
├── config.py        # JSON yapilandirma yonetimi
├── utils.py         # Wordlist, cikti, banner, tema, LogAdapter
├── setup.sh/.bat    # Tek komut kurulum
├── .github/         # Issue sablonlari
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

---

## Desteklenen Protokoller

| Protokol | Port | Kutuphane |
|----------|------|-----------|
| SSH | 22 | paramiko |
| FTP | 21 | ftplib |
| Telnet | 23 | socket |
| HTTP Basic | 80 | aiohttp |
| HTTPS Basic | 443 | aiohttp |
| HTTP POST | 80 | aiohttp |
| SMB | 445 | impacket |
| RDP | 3389 | socket (desteklenmiyor) |
| MySQL | 3306 | pymysql + cryptography |
| PostgreSQL | 5432 | asyncpg |
| Redis | 6379 | redis |
| MongoDB | 27017 | pymongo |
| VNC | 5900 | socket (RFB) |
| SMTP | 25 | smtplib |
| POP3 | 110 | poplib |
| IMAP | 143 | imaplib |
| LDAP | 389 | ldap3 |
| SNMP | 161 | pysnmp |

---

## Gereksinimler

- Python 3.10+
- Windows 10+ veya Linux
- WiFi tarama icin: Windows (yerel) veya Linux (nmcli/iwlist)
- MAC spoofing icin: Linux'ta sudo, Windows'ta Administrator
- WSL2 (opsiyonel, Linux native performansi icin)

---

## Lisans

MIT License — Detaylar icin [LICENSE](LICENSE).

---

> *"The quieter you become, the more you are able to hear."*
