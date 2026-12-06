# STYX-VEIN

[![tests](https://github.com/raxwqx/STYX-VEIN/actions/workflows/tests.yml/badge.svg)](https://github.com/raxwqx/STYX-VEIN/actions/workflows/tests.yml)

**Yetkili SQL injection tespiti için hızlı terminal aracı.**

STYX-VEIN, bir URL'deki query/path veya form POST alanlarını error-, boolean-
ve time-based probe'larla test eder. Amaç **tespit**, exploit değil. Veri
çekmez, dosya okumaz, shell açmaz, hedefte kalıcı değişiklik yapmaz.

```text
███████╗████████╗██╗   ██╗██╗  ██╗    ██╗   ██╗███████╗██╗███╗   ██╗
██╔════╝╚══██╔══╝╚██╗ ██╔╝╚██╗██╔╝    ██║   ██║██╔════╝██║████╗  ██║
███████╗   ██║    ╚████╔╝  ╚███╔╝     ██║   ██║█████╗  ██║██╔██╗ ██║
╚════██║   ██║     ╚██╔╝   ██╔██╗     ╚██╗ ██╔╝██╔══╝  ██║██║╚██╗██║
███████║   ██║      ██║   ██╔╝ ██╗     ╚████╔╝ ███████╗██║██║ ╚████║
╚══════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝      ╚═══╝  ╚══════╝╚═╝╚═╝  ╚═══╝
  STYX-VEIN  //  authorized SQL injection detection
```

> **Sadece yetkin olan sistemlerde kullan.** Bir hedefe test yapmadan önce
> yazılı izin al. Loopback dışındaki hedefler `--authorized` ve
> `--allow-host` olmadan reddedilir.

## Neler var?

- **Hata tabanlı tespit:** SQLite, MySQL, PostgreSQL, MSSQL ve Oracle hata
  imzalarını baseline ile karşılaştırır.
- **Boolean tabanlı tespit:** true/false payload çiftlerinin baseline'a
  benzerliğini ölçer; tek bir şüpheli yanıtı raporlamaz.
- **Time tabanlı tespit:** `SLEEP`/`pg_sleep`/`WAITFOR` probe'larını iki kez
  çalıştırır ve baseline süresiyle karşılaştırır.
- **Hızlı:** ThreadPool + keep-alive HTTP + global rate limiter. `--turbo`
  loopback için 16 worker / 100 req/s açar.
- **Kolay arayüz:** Argüman yoksa interaktif `URL>` istemi.
- **Scope koruması:** Loopback varsayılan; uzak hedef için açık izin.
- **Kanıt:** JSON ve CSV çıktısı; terminalde renkli bulgu tablosu.
- **Sınırlı:** `--max-requests` sert istek bütçesi; varsayılan 800.

## DDoS / load test yok

Bu araç **DDoS, DoS veya toplu yük testi yapmaz**. "Legal DDoS" diye bir şey
yoktur: yetkili olsa bile hedefi bunaltmaya yönelik trafik üretimi ayrı bir
kötüye kullanım riskidir. STYX-VEIN yalnızca sınırlı sayıda teşhis isteği
gönderir. `--turbo` bile sadece loopback'te çalışır ve `--max-requests` ile
sınırlıdır.

## Kurulum

Python 3.11+ ve standart kütüphane yeterli; çalışma zamanı bağımlılığı yok.

```console
$ cd styx-vein
$ python3 -m venv .venv && . .venv/bin/activate
$ pip install -e .
$ styx-vein --version
```

Kurulum yapmadan:

```console
$ python3 -m styx_vein --version
```

## Hızlı başlangıç (yerel demo)

Bir terminalde kasıtlı olarak zafiyetli demo lab'ı başlat:

```console
$ python3 demo/vulnerable_server.py
STYX-VEIN demo lab — intentionally vulnerable, loopback only
  http://127.0.0.1:8799/product?id=1
  http://127.0.0.1:8799/safe?id=1
  http://127.0.0.1:8799/time?id=1
  POST /login  username=admin&password=x
```

Başka bir terminalde tara:

```console
$ styx-vein -u "http://127.0.0.1:8799/product?id=1"
```

Argüman vermeden interaktif mod:

```console
$ styx-vein
URL> http://127.0.0.1:8799/product?id=1
POST data (blank for GET)>
techniques [E]rror/[B]oolean/[T]ime (default EB)>
turbo mode for loopback? [y/N]> y
```

## Örnekler

```console
# sadece hata tabanlı, hızlı
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --technique E

# boolean + time
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --technique BT --time-sec 2

# işaretli injection noktası
$ styx-vein -u "http://127.0.0.1:8799/product?id=1*" --technique EB

# form POST
$ styx-vein -u "http://127.0.0.1:8799/login" --data "username=admin&password=x"

# hızlı loopback taraması + JSON/CSV kanıtı
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --turbo \
            --json reports/vein.json --csv reports/vein.csv

# güvenli endpoint: bulgu çıkmamalı
$ styx-vein -u "http://127.0.0.1:8799/safe?id=1" --technique EB

# yetkili uzak hedef (iki bayrak birlikte gerekir)
$ styx-vein -u "https://staging.example.test/item?id=1" \
            --authorized --allow-host staging.example.test
```

## Çıktı ve çıkış kodları

- Bulgu varsa `1`, bulgu yoksa `0`, kullanım/scope hatasında `2`.
- `--json` ve `--csv` ile kanıt yazılır.
- Her bulgu bir **sinyal**dir; tam exploit kanıtı değildir.
- Dinamik sayfalar, WAF'ler ve uygulama hataları yanlış pozitif/negatif
  üretebilir. Bu yüzden boolean testi birden fazla çift ister ve time testi
  iki kez gecikme görmeden raporlamaz.

## Seçenekler

| Seçenek | Açıklama |
|:--|:--|
| `-u, --url` | Hedef URL; `*` ile tek nokta işaretlenir |
| `--data` | `application/x-www-form-urlencoded` POST gövdesi |
| `--method` | HTTP metodunu zorla |
| `--cookie`, `--header` | Ek header'lar |
| `--technique EBT` | `E` error, `B` boolean, `T` time (varsayılan `EB`) |
| `--threads` | Paralel parametre sayısı (1-32) |
| `--rate` | Global istek/sn (1-200) |
| `--timeout` | İstek timeout'u |
| `--max-requests` | Sert istek bütçesi (10-5000) |
| `--time-sec` | Time probe gecikmesi |
| `--turbo` | Loopback için 16 worker / 100 req/s |
| `--insecure` | TLS doğrulamasını kapat |
| `--authorized` | Uzak hedef için yazılı izin onayı |
| `--allow-host` | Uzak hedef allowlist'i (wildcard destekler) |
| `--json`, `--csv` | Kanıt dosyaları |
| `--quiet`, `--no-color` | Sade çıktı |
| `--batch` | Prompt açma |

## Testler

```console
$ python3 -m unittest discover -s tests -v
```

Testler gerçek demo sunucusuna karşı çalışır: error, boolean, time, POST,
marker, güvenli endpoint, scope, bütçe ve rapor çıktısı.

## Sınırlar

- Bu bir **sqlmap değildir**; veri dökümü, dosya okuma/yazma, OS komutu,
  privilege escalation veya WAF bypass otomasyonu yoktur.
- Tüm payload'lar küçük ve genel teşhis probe'larıdır.
- Sonuçlar hedefin o anki davranışına bağlıdır; hiçbir tarayıcı kusursuz
  değildir.
- Raporlar hedef URL'sini içerir; paylaşmadan önce gözden geçir.

## Lisans

MIT.
