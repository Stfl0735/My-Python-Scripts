# Python Network Scripts: Raw Scanner, Netcat, Connect Scanner



# English

Three small networking tools written from scratch with **only the Python standard library**. The goal of the project is to learn how network tools work under the hood: building packets byte by byte, reading raw responses, and handling sockets without third-party helpers.

| Tool | File | Needs root | What it does |
|------|------------------------------|-----------|--------------|
| Raw packet port scanner | `complex_tcp_scan_modes.py` | Yes | Builds IP and TCP headers by hand and sends SYN / ACK / FIN / XMAS / MAIMON scans |
| Netcat clone | `netcat_script.py` | No | Connects to or listens on a TCP port and pipes stdin/stdout through the socket |
| TCP connect scanner | `tcp_connect_scan_script.py` | No | Scans ports with a full TCP handshake |

 **Legal notice:** Only scan or connect to systems that you own or have explicit permission to test. Unauthorized scanning may be illegal. These tools are for learning and authorized testing.

## Requirements

- Python 3.8+
- Standard library only (`socket`, `struct`, `select`, `random`, `time`, `queue`, `sys`, `os`)
- Raw scanner: Linux (it uses `os.geteuid()` and raw sockets) and root privileges

---

## 1. Raw Packet Port Scanner

Crafts every packet manually: pseudo header, TCP header, IP header and both checksums (RFC 9293 and RFC 791). The kernel does not add anything because the socket uses `IP_HDRINCL`.

### Scan modes

| Mode | Aliases | TCP flags sent | Typical use |
|------|---------|----------------|-------------|
| SYN | `-sS`, `SYN` | SYN | Half-open scan, finds open ports |
| ACK | `-sA`, `ACK` | ACK | Maps firewall rules (filtered vs unfiltered) |
| FIN | `-sF`, `FIN` | FIN | Stealthier scan, relies on RFC 793 behaviour |
| XMAS | `-sX`, `XMAS` | FIN + PSH + URG | Same idea as FIN |
| MAIMON | `-sM`, `MAIMON` | FIN + ACK | Same idea as FIN |

### How it works

1. `pseudo_header()` builds the pseudo header used by the TCP checksum.
2. `mode_selector()` converts the scan mode into a flag bit pattern.
3. `hcreate()` builds the TCP header (random sequence number, ACK number when the ACK flag is set, window 8192) and calculates its checksum.
4. `iphdr()` builds the IPv4 header (TTL 128, DF set, random identification) and its checksum.
5. `send_packet()` sends the packet through a raw socket.
6. `scan_loop()` opens the listener **before** sending, sends one packet per port, then `collect_responses()` waits for answers with `select`.
7. `parse_response()` extracts the TCP flags from the received IP packet, and `classify_result()` turns them into a port state.

### Result states

| State | Meaning |
|-------|---------|
| `open` | SYN scan received SYN/ACK |
| `closed` | RST received |
| `filtered` | No answer in SYN/ACK scans (probably dropped by a firewall) |
| `unfiltered` | ACK scan received RST (no filter, but open/closed is unknown) |
| `open\|filtered` | No answer in FIN/XMAS/MAIMON scans (cannot be distinguished) |
| `unexpected` | A flag combination the scanner does not handle |

### Usage

Currently the file runs a demo against localhost with every mode:

```bash
sudo python3 complex_tcp_scan_modes.py
```

Or use it from your own code:

```python
from complex_tcp_scan_modes import scan_loop

scan_loop([22, 80, 443, 8080], "-sS", "192.168.1.10", "192.168.1.20")
#          ports               mode   source ip       destination ip
```

Parameters: `sport` (default `40000`) is the source port and `timeout` (default `2.0` seconds) is the total time to wait for answers. `srcip` must be your real source address.

### Limitations

- IPv4 and TCP only
- Packets are sent one by one, answers are collected afterwards
- One fixed source port and one global timeout
- No command line interface yet (the `__main__` block is a demo; it also tests an invalid mode `-sZ` on purpose)
- Results depend on how the target OS answers; FIN/XMAS/MAIMON scans do not work against every system (for example Windows hosts)

---

## 2. Netcat Clone

A minimal netcat for TCP. It forwards data in both directions using `select`: socket → screen and keyboard (or pipe) → socket.

### Usage

```bash
# Client mode: connect to HOST on PORT
python3 netcat_script.py HOST PORT

# Listen mode: wait for one connection on PORT
python3 netcat_script.py -l PORT
```

Example (two terminals):

```bash
# Terminal 1
python3 netcat_script.py -l 4444

# Terminal 2
python3 netcat_script.py 127.0.0.1 4444
```

Pipes work too:

```bash
echo "hello" | python3 netcat_script.py 127.0.0.1 4444
python3 netcat_script.py -l 4444 > received.bin
```

### Design notes

- `os.read()` is used on stdin instead of `sys.stdin.read()`, because buffered reads can hide data from `select`.
- When stdin reaches EOF the program calls `shutdown(SHUT_WR)`: it tells the other side that nothing more will be sent but keeps receiving.
- `sendall()` is used so partial sends do not lose data.
- The listening socket is closed right after `accept()`; only the connection is used.
- `SO_REUSEADDR` is set so the port can be reused immediately.

### Limitations

IPv4 and TCP only, one connection per run, no UDP, no command execution option (`-e`), no timeouts.

---

## 3. TCP Connect Scanner

A simple scanner that uses the operating system's normal `connect()`. It completes the full three-way handshake, so it needs no root privileges but it is more visible in target logs than the raw SYN scan.

### Usage

```python
from tcp_connect_scan_script import tcp_connect_scanner, list_creator

# scan ports 20-38 on localhost with timeout index 4 (10 ms)
tcp_connect_scanner("127.0.0.1", list_creator(20, 38), 4)
```

Or run the file directly to execute the example in `main()`:

```bash
python3 tcp_connect_scan_script.py
```

### Timeout levels

`tout_val` is an index into `TOUT_MS`:

| Index | 0 | 1 | 2 | 3 (default) | 4 | 5 |
|-------|---|---|---|-------------|---|---|
| Timeout | 300 ms | 100 ms | 50 ms | 20 ms | 10 ms | 5 ms |

Lower timeouts are faster but may report slow hosts as `filtered`. They are fine for localhost and risky for remote targets.

### Result states

| State | Meaning |
|-------|---------|
| `open` | Connection succeeded |
| `closed` | Connection refused (RST) |
| `filtered` | Timed out |
| `error (...)` | Another OS error, the reason is included |

### Helper

`list_creator(minval, maxval)` returns a list of ports from `minval` to `maxval`, both included.

---

## Which tool should I use?

| Situation | Tool |
|-----------|------|
| No root access, quick check | Connect scanner |
| Learn packet crafting, test firewall behaviour | Raw scanner |
| Move data or test a service by hand | Netcat clone |

## Project structure

```
.
├── complex_tcp_scan_modes.py
├── netcat_script.py
├── tcp_connect_scan_script.py
└── README.md
```

## Roadmap ideas

- Command line interface for the raw scanner
- Concurrent or batched scanning
- Service/banner detection
- UDP support

---

### Author's Note:

My original plan was to develop these three scripts into a CLI-based port scanner. 
This tool was intended to include built-in ICMP and ARP scanners, Nmap version scanning, vulnerability and fingerprinting scripts, and integration with `ffuf` (with plans to later incorporate tools like `sqlmap`). 
It was also going to feature a decision-tree-based, minimal LLM integration—designed to handle edge cases—resulting in a pentest scan automation system that does not rely entirely on an LLM. 
However, due to certain developments—including a disruptive, almost sabotage-like experience while experimenting with AI-assisted coding 
(I wrote the code myself, though I used AI to fix minor errors; the Netcat script, specifically, was generated by an AI based on material I provided from the book *Black Hat Python*)—
and having exhausted myself over the last six months reading RFCs, I have decided to release these as three independent scripts. I am grateful that I kept them as separate files rather than merging them into a single, nearly-complete project. 
Perhaps in the future—if I find myself interning or working within the defense industry, an independent cybersecurity research unit, or a public-sector cybersecurity agency—I might revisit and further develop this tool. For now, however, I am leaving it exactly as it is. 
### The following are the RFCs and port scanner source codes I read and analyzed during the development process:
RFC 9293
- For the complex scan modes implemented in this tool.
RFC 6056
- For randomizing ephemeral ports during automated port scanning to ensure a more secure scan.
RFC 6298
- For TCP transmission timing rules, used to analyze whether packets are dropped during transmission.
RFC 1812
- A reference document required for the ICMP scanner.
RFC 826
- A reference document required for the ARP scanner.
Strobe
- A port scanner developed by Julian Assange. https://github.com/whackashoe/strobe/blob/master/strobe.c
Nmap
- A port scanner developed by Gordon Lyon. https://phrack.org/issues/51/the-art-of-scanning#article
scantcp.c
- A port scanner developed by Uriel Maimon. https://phrack.org/issues/49/tcp-port-stealth-scanning#article

### For those wondering why I chose a decision tree-based architecture instead of relying solely on an LLM, or why I didn't use existing frameworks like Scapy:
1) LLMs are non-deterministic—meaning they produce outputs with a high degree of randomness—and, unless run locally, they incur costs (such as token usage).
Therefore, I opted for a decision tree combined with a minimal, local, and uncensored LLM (as opposed to large-scale "frontier" models).
2) As for why I didn't use pre-existing tools like Scapy: my primary motivation was a desire to delve into the technical details and learn the underlying mechanisms from the ground up.
However, as I later began reading and analyzing RFCs and old source code, I realized that "getting your hands dirty"—even when using such tools—is far more important, and that the abstraction these tools provide isn't particularly instructive.
---

# 🇹🇷 Türkçe

Sadece **Python standart kütüphanesi** kullanılarak sıfırdan yazılmış üç küçük ağ aracı. Projenin amacı, ağ araçlarının arka planda nasıl çalıştığını öğrenmek: paketleri bayt bayt oluşturmak, ham cevapları okumak ve soketleri üçüncü parti yardımcılar olmadan yönetmek.

| Araç | Dosya | Root gerekir mi | Ne yapar |
|------|--------------------------------------|----------------|----------|
| Ham paket port tarayıcısı | `complex_tcp_scan_modes.py` | Evet | IP ve TCP başlıklarını elle oluşturur, SYN / ACK / FIN / XMAS / MAIMON taramaları yapar |
| Netcat klonu | `netcat_script.py` | Hayır | Bir TCP portuna bağlanır ya da dinler, stdin/stdout'u sokete bağlar |
| TCP connect tarayıcısı | `tcp_connect_scan_script.py` | Hayır | Tam TCP el sıkışmasıyla port tarar |

 **Yasal uyarı:** Sadece sahibi olduğun ya da test etmek için açık izin aldığın sistemleri tara veya bağlan. İzinsiz tarama yasa dışı olabilir. Bu araçlar öğrenme ve yetkili testler içindir.

## Gereksinimler

- Python 3.8+
- Sadece standart kütüphane (`socket`, `struct`, `select`, `random`, `time`, `queue`, `sys`, `os`)
- Ham tarayıcı: Linux (`os.geteuid()` ve raw soket kullanır) ve root yetkisi

---

## 1. Ham Paket Port Tarayıcısı

Her paketi elle hazırlar: pseudo header, TCP başlığı, IP başlığı ve iki checksum (RFC 9293 ve RFC 791). Soket `IP_HDRINCL` kullandığı için çekirdek hiçbir şey eklemez.

### Tarama modları

| Mod | Takma adlar | Gönderilen TCP bayrakları | Tipik kullanım |
|-----|-------------|---------------------------|----------------|
| SYN | `-sS`, `SYN` | SYN | Yarı açık tarama, açık portları bulur |
| ACK | `-sA`, `ACK` | ACK | Güvenlik duvarı kurallarını haritalar (filtered / unfiltered) |
| FIN | `-sF`, `FIN` | FIN | Daha sessiz tarama, RFC 793 davranışına dayanır |
| XMAS | `-sX`, `XMAS` | FIN + PSH + URG | FIN ile aynı mantık |
| MAIMON | `-sM`, `MAIMON` | FIN + ACK | FIN ile aynı mantık |

### Nasıl çalışır

1. `pseudo_header()` TCP checksum için gereken pseudo header'ı oluşturur.
2. `mode_selector()` tarama modunu bayrak bit desenine çevirir.
3. `hcreate()` TCP başlığını oluşturur (rastgele sequence numarası, ACK bayrağı varsa ACK numarası, pencere 8192) ve checksum'ı hesaplar.
4. `iphdr()` IPv4 başlığını oluşturur (TTL 128, DF set, rastgele identification) ve checksum'ını hesaplar.
5. `send_packet()` paketi raw soketle gönderir.
6. `scan_loop()` dinleyiciyi gönderimden **önce** açar, her port için bir paket yollar, sonra `collect_responses()` `select` ile cevapları bekler.
7. `parse_response()` gelen IP paketinden TCP bayraklarını çıkarır, `classify_result()` bunları port durumuna çevirir.

### Sonuç durumları

| Durum | Anlamı |
|-------|--------|
| `open` | SYN taramasında SYN/ACK geldi |
| `closed` | RST geldi |
| `filtered` | SYN/ACK taramalarında cevap yok (muhtemelen güvenlik duvarı düşürdü) |
| `unfiltered` | ACK taramasında RST geldi (filtre yok ama açık/kapalı bilinmiyor) |
| `open\|filtered` | FIN/XMAS/MAIMON taramalarında cevap yok (ayırt edilemez) |
| `unexpected` | Tarayıcının işlemediği bir bayrak kombinasyonu |

### Kullanım

Şu an dosya, localhost üzerinde tüm modları deneyen bir demo çalıştırıyor:

```bash
sudo python3 complex_tcp_scan_modes.py
```

Ya da kendi kodundan kullan:

```python
from complex_tcp_scan_modes import scan_loop

scan_loop([22, 80, 443, 8080], "-sS", "192.168.1.10", "192.168.1.20")
#          portlar              mod    kaynak ip       hedef ip
```

Parametreler: `sport` (varsayılan `40000`) kaynak port, `timeout` (varsayılan `2.0` saniye) cevaplar için toplam bekleme süresidir. `srcip` gerçek kaynak adresin olmalıdır.

### Sınırlamalar

- Sadece IPv4 ve TCP
- Paketler tek tek gönderilir, cevaplar sonra toplanır
- Tek sabit kaynak port ve tek genel timeout
- Henüz komut satırı arayüzü yok (`__main__` bloğu bir demo; geçersiz `-sZ` modunu bilerek test eder)
- Sonuçlar hedef işletim sisteminin cevabına bağlıdır; FIN/XMAS/MAIMON taramaları her sistemde çalışmaz (örneğin Windows hostlar)

---

## 2. Netcat Klonu

TCP için minimal bir netcat. `select` ile iki yönlü veri aktarır: soket → ekran ve klavye (veya pipe) → soket.

### Kullanım

```bash
# İstemci modu: HOST'un PORT'una bağlan
python3 netcat_script.py HOST PORT

# Dinleme modu: PORT'ta tek bir bağlantı bekle
python3 netcat_script.py -l PORT
```

Örnek (iki terminal):

```bash
# Terminal 1
python3 netcat_script.py -l 4444

# Terminal 2
python3 netcat_script.py 127.0.0.1 4444
```

Pipe da çalışır:

```bash
echo "hello" | python3 netcat_script.py 127.0.0.1 4444
python3 netcat_script.py -l 4444 > received.bin
```

### Tasarım notları

- stdin için `sys.stdin.read()` yerine `os.read()` kullanılır, çünkü tamponlu okuma `select`'ten veriyi gizleyebilir.
- stdin EOF'a ulaşınca `shutdown(SHUT_WR)` çağrılır: karşı tarafa artık veri göndermeyeceğini söyler ama almaya devam eder.
- Kısmi gönderimde veri kaybolmasın diye `sendall()` kullanılır.
- Dinleme soketi `accept()` sonrası hemen kapatılır; sadece bağlantı soketi kullanılır.
- Port hemen tekrar kullanılabilsin diye `SO_REUSEADDR` ayarlanır.

### Sınırlamalar

Sadece IPv4 ve TCP, çalışma başına tek bağlantı, UDP yok, komut çalıştırma seçeneği (`-e`) yok, timeout yok.

---

## 3. TCP Connect Tarayıcısı

İşletim sisteminin normal `connect()` çağrısını kullanan basit bir tarayıcı. Tam üçlü el sıkışmayı tamamlar; root gerekmez ama hedefin loglarında ham SYN taramasından daha görünürdür.

### Kullanım

```python
from tcp_connect_scan_script import tcp_connect_scanner, list_creator

# localhost'ta 20-38 portlarını timeout indeksi 4 (10 ms) ile tara
tcp_connect_scanner("127.0.0.1", list_creator(20, 38), 4)
```

Ya da dosyayı doğrudan çalıştırıp `main()` içindeki örneği çalıştır:

```bash
python3 tcp_connect_scan_script.py
```

### Timeout seviyeleri

`tout_val`, `TOUT_MS` listesinin indeksidir:

| İndeks | 0 | 1 | 2 | 3 (varsayılan) | 4 | 5 |
|--------|---|---|---|----------------|---|---|
| Timeout | 300 ms | 100 ms | 50 ms | 20 ms | 10 ms | 5 ms |

Düşük timeout daha hızlıdır ama yavaş hostları `filtered` gösterebilir. localhost için uygundur, uzak hedeflerde risklidir.

### Sonuç durumları

| Durum | Anlamı |
|-------|--------|
| `open` | Bağlantı başarılı |
| `closed` | Bağlantı reddedildi (RST) |
| `filtered` | Zaman aşımı |
| `error (...)` | Başka bir işletim sistemi hatası, sebebi yazılır |

### Yardımcı fonksiyon

`list_creator(minval, maxval)`, `minval`'dan `maxval`'a kadar (ikisi dahil) port listesi döndürür.

---

## Hangi aracı kullanmalı?

| Durum | Araç |
|-------|------|
| Root yok, hızlı kontrol | Connect tarayıcısı |
| Paket oluşturmayı öğrenmek, güvenlik duvarı davranışını test etmek | Ham tarayıcı |
| Elle veri aktarmak veya bir servisi denemek | Netcat klonu |

## Proje yapısı

```
.
├── complex_tcp_scan_modes.py
├── netcat_script.py
├── tcp_connect_scan_script.py
└── README.md
```



### Yazarın Notu:
Normalde bu elimdeki 3 scripti bir cli üzerinde çalışan port scanner toolu olarak geliştirip bu toolu da içinde kendi ICMP ve ARP scanneri, nmap version scan ve vulnerability and fingerprinting scripts ve ffuf entegrasyonları
(daha sonrasında sqlmap gibi toolları da implemente edecektim) + bir decision treesi ile minimal düzeyde LLM entegrasyonu olan(edge cases için) Non-LLM Reliant Pentest Scan Otomasyonu yapacaktım ama yaşadığım bazı gelişmeler 
ve biraz da ai assisted coding(kimi yerlerde yardım aldım ama yazdığım şu kodlardan netcat script hariç diğerlerini ben yazdım ai fixledi ufak hata varsa ve netcat scripti de black hat python kitabının içindeki o sayfaları atarak 
o temelde ai'ye kodlattım) denerken yaşadığım sabotajımsı bir durumun sonucunda 6 ay boyunca rfc okumaktan tükenmiş bir halde başka bir repoda oluşturduğum ve neredeyse bitmek üzere olan bu tool projesini de -iyi ki 3 ayrı dosyada oluşturup
birleştirmediğim için kendime minnettarım- için 3 tane independent script olarak yayınlamaya karar verdim. Olur da bir savunma sanayii, bağımsız bir siber güvenlik araştırma birimi ya da siber güvenlikle alakalı bir kamu
kurumunda staj yaparken ya da çalışırken geliştirmek isterim. Ama şu anda şu halde tamamen bırakıyorum.
### Geliştirme sürecinde Okuduğum ve Analiz ettiğim RFC'ler ve port scanner kaynak kodları ektedir:
RFC 9293 
-Bu tooldaki kompleks scan modları için
RFC 6056 
-Otomasyonda Port Scanning esnasında Ephemeral Portları randomize edip daha güvenli bir scan yapmak için
RFC 6298
-Paket gönderimi esnasında paketlerin düşüp düşmemesini analiz etmek için tcp transmission süre kuralları
RFC 1812
-ICMP scanneri için gereken bir doküman.
RFC 826
-ARP scanneri için gereken bir doküman.
Strobe
-Julian Assange tarafından geliştirilen port scanner. https://github.com/whackashoe/strobe/blob/master/strobe.c
Nmap 
- Gordon Lyon tarafından geliştirilen port scanner. https://phrack.org/issues/51/the-art-of-scanning#article
scantcp.c 
-Uriel Maimon tarafından geliştirilen port scanner. https://phrack.org/issues/49/tcp-port-stealth-scanning#article

### Peki neden LLM yerine decision tree based bir mimari kullanıp LLM kullanmadın ya da scapydir vb yapıları kullanmadın diye soracak olanlara özel:
1)LLM'ler non deterministik yani rastgeleselliği yüksek çıktılar verdikleri ve local bir model olmadığı sürece tokenleri vb. maliyetli
olduğu için decision tree + minimal LLM(local ve uncensored bir model tabanlı olacaktı bu da frontier modellerdense) kullanımını tercih ettim.
2)Scapy gibi hazır araçları kullanmama sebebim ise tamamen detaya inip öğrenmek isteğimden kaynaklıydı en başta. Ama daha sonrasında RFC'leri ve kaynak kodlarını okuyup 
analiz ettikçe bu tarz toolları kullanırken bile elleri kirletmek daha önemli bir konu ve bu toolların sağladığı soyutlama o kadar da öğretici olmuyor.
