# STYX-VEIN

[![Testler](https://github.com/raxwqx/STYX-VEIN/actions/workflows/tests.yml/badge.svg)](https://github.com/raxwqx/STYX-VEIN/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/raxwqx/STYX-VEIN?style=flat-square&color=2ea043)](https://github.com/raxwqx/STYX-VEIN/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?style=flat-square&logo=python&logoColor=white)](#gereksinimler)
[![Lisans](https://img.shields.io/github/license/raxwqx/STYX-VEIN?style=flat-square&color=blue)](LICENSE)
[![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-2ea043?style=flat-square)](#gereksinimler)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-555?style=flat-square)](#gereksinimler)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-6f42c1?style=flat-square)](#çıktılar)
[![Scope](https://img.shields.io/badge/scope-authorized%20targets%20only-critical?style=flat-square)](#kapsam-ve-yetkilendirme)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat-square)](#katkı)
[![GitHub yıldız](https://img.shields.io/github/stars/raxwqx/STYX-VEIN?style=flat-square&color=e3b341)](https://github.com/raxwqx/STYX-VEIN/stargazers)

[English](README.md) · **Türkçe**

> Terminal için hızlı, bağımlılıksız SQL injection **tespit** aracı.
> Yetkili güvenlik testleri, laboratuvar çalışmaları ve CI kontrolleri için.

```text
███████╗████████╗██╗   ██╗██╗  ██╗    ██╗   ██╗███████╗██╗███╗   ██╗
██╔════╝╚══██╔══╝╚██╗ ██╔╝╚██╗██╔╝    ██║   ██║██╔════╝██║████╗  ██║
███████╗   ██║    ╚████╔╝  ╚███╔╝     ██║   ██║█████╗  ██║██╔██╗ ██║
╚════██║   ██║     ╚██╔╝   ██╔██╗     ╚██╗ ██╔╝██╔══╝  ██║██║╚██╗██║
███████║   ██║      ██║   ██╔╝ ██╗     ╚████╔╝ ███████╗██║██║ ╚████║
╚══════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝      ╚═══╝  ╚══════╝╚═╝╚═╝  ╚═══╝
  STYX-VEIN  //  authorized SQL injection detection
  loopback-first  ·  detection only  ·  no exploitation
```

STYX-VEIN; URL parametrelerini, `*` ile işaretlenmiş injection noktalarını ve
form gövdelerini **error-based**, **boolean-based** ve isteğe bağlı
**time-based** testlerle inceler. Linkleri ve formları keşfetmek için siteyi
crawl da edebilir. Kanıt üretir ve CI dostu çıkış kodu döndürür. Veri çekmez,
dosya okumaz/yazmaz, OS komutu çalıştırmaz, yetki yükseltmez ve hedefte
değişiklik yapmaz.

---

## İçindekiler

- [Neden STYX-VEIN?](#neden-styx-vein)
- [Özellikler](#özellikler)
- [Gereksinimler](#gereksinimler)
- [Kurulum](#kurulum)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Kullanım](#kullanım)
- [Tespit teknikleri](#tespit-teknikleri)
- [Komut referansı](#komut-referansı)
- [Çıktılar](#çıktılar)
- [Kapsam ve yetkilendirme](#kapsam-ve-yetkilendirme)
- [Performans ve sınırlar](#performans-ve-sınırlar)
- [Proje yapısı](#proje-yapısı)
- [Testler](#testler)
- [Sınırlamalar](#sınırlamalar)
- [Katkı](#katkı)
- [Lisans](#lisans)

---

## Neden STYX-VEIN?

Çoğu SQL injection tarayıcısı ya ağır bir çatı ya da kapalı bir kutu. STYX-VEIN
bilerek küçük tutuldu:

- **Tek komut, tek hedef.** URL'yi yapıştır, net cevabı al.
- **Sadece standart kütüphane.** Pip bağımlılığı, servis veya veritabanı yok.
- **Temkinli tespit.** Tek bir tuhaf yanıt değil, tekrarlanabilir kanıt arar.
- **Varsayılan olarak güvenli.** Loopback varsayılan; uzak hedef için iki açık
  bayrak gerekir.
- **Okunabilir kanıt.** İnsan için terminal çıktısı; otomasyon için JSON, CSV,
  Markdown ve SARIF.

---

## Özellikler

| Özellik | Açıklama |
|:--|:--|
| **Üç tespit motoru** | SQLite, MySQL, PostgreSQL, MSSQL ve Oracle hata imzaları; boolean yanıt farkı; isteğe bağlı zaman gecikmesi. |
| **Hızlı yerel tarama** | Keep-alive HTTP, thread pool, ortak rate limiter ve loopback'e özel `--turbo`. |
| **Esnek hedefler** | Query string, `*` işaretli path/query noktası, form-encoded POST gövdesi ve özel HTTP metodu. |
| **Sınırlı crawl** | `--crawl` aynı hosttaki linkleri izler, GET/POST formlarını bulur ve parametrelerini tarar; sayfa ve derinlik sınırlıdır. |
| **Kimlik doğrulama ve tempo** | HTTP Basic auth, bearer token ve nazik taramalar için `--delay`/`--jitter`. |
| **Kapsam koruması** | Loopback varsayılan; uzak hedef için `--authorized` **ve** eşleşen `--allow-host`. |
| **Dört rapor formatı** | JSON kanıtı, CSV satırları, Markdown raporu ve CI panoları için SARIF 2.1.0. |
| **Güven filtresi** | `--min-confidence` ile yalnızca `LOW`, `MEDIUM` veya `HIGH` sinyalleri raporla. |
| **HTTP proxy desteği** | Burp, ZAP veya başka bir araya giren proxy üzerinden `--proxy` ile tara. |
| **TLS kontrolleri** | Özel User-Agent, ek header, cookie ve laboratuvar sertifikaları için `--insecure`. |
| **31 test** | Paket içindeki zafiyetli lab sunucusuna karşı gerçek uçtan uca testler. |

---

## Gereksinimler

- **Python 3.11+**
- Linux, macOS veya Windows
- Çalışma zamanı bağımlılığı yok
- Kaynak kopyasını çalıştırmak için derleme aracı gerekmez

---

## Kurulum

### Seçenek 1 — pipx (CLI kullanımı için önerilir)

```console
$ pipx install git+https://github.com/raxwqx/STYX-VEIN.git
$ styx-vein --version
STYX-VEIN 0.3.0
```

### Seçenek 2 — sanal ortamda pip

```console
$ git clone https://github.com/raxwqx/STYX-VEIN.git
$ cd STYX-VEIN
$ python3 -m venv .venv
$ . .venv/bin/activate          # Windows: .venv\Scripts\activate
$ pip install -e .
$ styx-vein --version
```

### Seçenek 3 — kurulum yapmadan çalıştır

```console
$ git clone https://github.com/raxwqx/STYX-VEIN.git
$ cd STYX-VEIN
$ python3 -m styx_vein --version
# veya
$ ./styx-vein --version
```

---

## Hızlı başlangıç

Depo, **kasıtlı olarak zafiyetli bir yerel lab** içerir. Yalnızca loopback'e
bağlanır ve asla dağıtılmamalıdır.

1. terminal — lab'ı başlat:

```console
$ python3 demo/vulnerable_server.py
STYX-VEIN demo lab — intentionally vulnerable, loopback only
  http://127.0.0.1:8799/product?id=1
  http://127.0.0.1:8799/safe?id=1
  http://127.0.0.1:8799/time?id=1
  POST /login  username=admin&password=x
Press Ctrl+C to stop.
```

2. terminal — tara:

```console
$ styx-vein -u "http://127.0.0.1:8799/product?id=1"
```

Örnek sonuç:

```text
[*] target   http://127.0.0.1:8799/product?id=1
[*] points   id (query)
[*] mode     error + boolean · 6 workers · 25 req/s · budget 800
[*] scope    loopback only (127.0.0.1)
──────────────────────────────────────────────────────────────
[+] id: 4 req · 0.01s · 1 finding(s)
╭────────────────────────────────────────────────────────────╮
│ FINDINGS                                                   │
├────────────────────────────────────────────────────────────┤
│ PARAM   TECH    CONF   EVIDENCE                            │
│ id      error   HIGH   sqlite error signature ...          │
╰────────────────────────────────────────────────────────────╯

[*] 4 requests in 0.14s
[+] 1 finding(s) recorded
```

Güvenli endpoint'te temiz sonuç:

```console
$ styx-vein -u "http://127.0.0.1:8799/safe?id=1" --technique EB
[*] no findings
```

Ya da crawler'ın lab linklerini ve formlarını bulmasına izin ver:

```console
$ styx-vein -u "http://127.0.0.1:8799/" --crawl
```

---

## Kullanım

### İnteraktif mod

Argüman yoksa STYX-VEIN gerekli bilgileri sorar:

```console
$ styx-vein
URL> http://127.0.0.1:8799/product?id=1
POST data (blank for GET)>
techniques [E]rror/[B]oolean/[T]ime (default EB)>
turbo mode for loopback? [y/N]> y
```

### Sık kullanılan komutlar

```console
# Sadece error-based — en hızlısı
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --technique E

# Boolean + time-based, 3 saniye gecikme
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --technique BT --time-sec 3

# Injection noktasını işaretle
$ styx-vein -u "http://127.0.0.1:8799/product?id=1*" --technique EB

# POST form
$ styx-vein -u "http://127.0.0.1:8799/login" \
            --data "username=admin&password=x"

# Oturumlu istek
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" \
            --cookie "session=abc123" \
            --header "X-Lab: styx"

# Hızlı yerel tarama + tüm rapor formatları
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --turbo \
            --json out/vein.json --csv out/vein.csv \
            --md out/vein.md --sarif out/vein.sarif

# Yalnızca yüksek güvenli bulgular
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --min-confidence HIGH
```

### Site crawl etme

`--crawl` verilen sayfadan başlar, aynı hosttaki linkleri izler, HTML formlarını
bulur ve bulduğu tüm query parametreleri ile form alanlarını tarar:

```console
$ styx-vein -u "http://127.0.0.1:8799/" --crawl --crawl-pages 10 --crawl-depth 2
```

Crawl sınırlı ve temkinlidir:

- yalnızca aynı host ve port;
- en fazla `--crawl-pages` sayfa (varsayılan 12) ve `--crawl-depth` link
  derinliği (varsayılan 2);
- tarama başına en fazla 40 keşfedilen hedef;
- `logout`, `delete`, `remove`, `reset` gibi yıkıcı görünen linkler atlanır;
- redirect'ler takip edilmez; her crawl isteği aynı `--max-requests` bütçesini
  ve hız limitini kullanır.

Crawler statik HTML okur. JavaScript çalıştırmaz; bu nedenle istemci tarafında
oluşturulan link ve formlar keşfedilmez.

### Kimlik doğrulamalı ve tempolu taramalar

```console
# HTTP Basic auth
$ styx-vein -u "http://127.0.0.1:8799/basic?id=1" --auth admin:s3cr3t

# Bearer token
$ styx-vein -u "https://staging.example.test/item?id=1" \
            --bearer "$TOKEN" --authorized --allow-host staging.example.test

# Hassas bir staging sisteminde yavaşla
$ styx-vein -u "https://staging.example.test/item?id=1" \
            --authorized --allow-host staging.example.test \
            --rate 5 --delay 0.4 --jitter 0.3
```

`--auth` ve `--bearer` birlikte kullanılamaz. Kimlik bilgileri yalnızca istek
header'larında kullanılır ve raporlara yazılmaz.

### Araya giren proxy üzerinden

```console
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" \
            --proxy http://127.0.0.1:8080
```

Proxy kimlik bilgileri URL'ye gömülebilir:

```console
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" \
            --proxy http://user:pass@127.0.0.1:8080
```

Kimlik bilgileri terminal çıktısında maskelenir. Proxy de doğrudan tarama gibi
sınırlı sayıda istek alır.

### Yetkili uzak hedef

İki bayrak birlikte gerekir; host tam eşleşmeli veya wildcard ile eşleşmelidir:

```console
$ styx-vein -u "https://staging.example.test/item?id=1" \
            --authorized --allow-host staging.example.test
```

### Hız ayarları

| Ayar | Worker | Hız | Kapsam |
|:--|--:|--:|:--|
| varsayılan | 6 | 25 istek/sn | izinli tüm hedefler |
| `--turbo` | 16 | 100 istek/sn | **yalnızca loopback** |
| manuel | `--threads` | `--rate` | izinli tüm hedefler |

`--threads` en fazla 32, `--rate` en fazla 200 istek/sn'dir. `--max-requests`
tüm tarama için sert istek bütçesidir (varsayılan: 800).

---

## Tespit teknikleri

| Bayrak | Teknik | Ne yapar? | Güven |
|:--|:--|:--|:--|
| `E` | Error-based | Tırnak/parantez probe'ları gönderir ve baseline'da olmayan DB hata imzalarını arar. | `HIGH` |
| `B` | Boolean-based | True/false payload çiftlerini yanıt benzerliği ve uzunluğuyla baseline ile karşılaştırır. Tekrarlanabilir fark ister. | `MEDIUM`–`HIGH` |
| `T` | Time-based | DB'ye özel gecikme payload'larını iki kez çalıştırır ve yanıt süresini baseline medyanıyla karşılaştırır. | `HIGH` |

Teknikler her parametrede sırayla çalışır. Bir parametre bulgu ürettiğinde o
parametrede kalan teknikler atlanır. Seçim için `--technique EB`,
`--technique BT` veya `--technique EBT` kullan.

<details>
<summary><strong>Boolean kontrolü yanlış pozitifleri nasıl azaltır?</strong></summary>

<br>

Her payload çifti için STYX-VEIN üç değer kaydeder: *true* yanıtın baseline'a
benzerliği, *false* yanıtın baseline'a benzerliği ve iki yanıtın birbirine
benzerliği.

Bir çift yalnızca true yanıt baseline'a çok yakınken, false yanıt belirgin
şekilde ayrışıyorsa ve fark tutarlıysa güçlü sayılır. Parametre, en az bir güçlü
çift varsa raporlanır; tek ve marjinal çift atılır. Dinamik sayfalar ve WAF'ler
yine de yanlış pozitif/negatif üretebilir; bulgular kanıt değil sinyaldir.

</details>

---

## Komut referansı

| Seçenek | Açıklama |
|:--|:--|
| `-u, --url URL` | Hedef URL; `*` tek injection noktasını işaretler. |
| `--data BODY` | Form-encoded POST gövdesi; `*` tek alanı işaretler. |
| `--method METHOD` | HTTP metodunu zorla. |
| `--crawl` | Aynı hosttaki linkleri ve formları keşfet. |
| `--crawl-depth N` | Crawl link derinliği, `0`–`4` (varsayılan: 2). |
| `--crawl-pages N` | En fazla HTML sayfası, `1`–`50` (varsayılan: 12). |
| `--cookie VALUE` | Cookie header'ı. |
| `--header "Name: value"` | Ek header; tekrarlanabilir. |
| `--auth USER:PASS` | HTTP Basic kimlik doğrulaması. |
| `--bearer TOKEN` | Bearer token kimlik doğrulaması. |
| `--user-agent VALUE` | Özel User-Agent. |
| `--technique EBT` | `E` error, `B` boolean, `T` time (varsayılan: `EB`). |
| `--threads N` | Paralel parametre, `1`–`32` (varsayılan: 6). |
| `--rate N` | Saniyedeki global istek, `1`–`200` (varsayılan: 25). |
| `--delay SECONDS` | İstekler arasında sabit gecikme, `0`–`5`. |
| `--jitter SECONDS` | Ek rastgele gecikme, `0`–`5`. |
| `--timeout SECONDS` | İstek timeout'u, `1`–`60` (varsayılan: 10). |
| `--max-requests N` | Sert istek bütçesi, `10`–`5000` (varsayılan: 800). |
| `--time-sec SECONDS` | Time-based probe gecikmesi (varsayılan: 2). |
| `--turbo` | Loopback'e özel: 16 worker, 100 istek/sn. |
| `--proxy URL` | HTTP proxy, isteğe bağlı `http://user:pass@host:port`. |
| `--insecure` | TLS sertifika doğrulamasını kapat. |
| `--authorized` | Uzak hedef için yazılı izni onayla. |
| `--allow-host HOST` | Uzak host allowlist'i; tekrarlanabilir, wildcard destekler. |
| `--min-confidence LEVEL` | `LOW`, `MEDIUM` veya `HIGH` (varsayılan: `LOW`). |
| `--json PATH` | JSON kanıtı yaz. |
| `--csv PATH` | CSV bulguları yaz. |
| `--md PATH` | Markdown raporu yaz. |
| `--sarif PATH` | SARIF 2.1.0 logu yaz. |
| `--quiet` | Banner ve ilerleme çıktısını bastır. |
| `--no-color` | ANSI rengini kapat. |
| `--batch` | Prompt açma; `--url` zorunlu. |
| `--version` | Sürümü yazdır ve çık. |

---

## Çıktılar

| Format | Bayrak | Ne için? |
|:--|:--|:--|
| Terminal | varsayılan | İnteraktif inceleme |
| JSON | `--json PATH` | Tam kanıt, otomasyon |
| CSV | `--csv PATH` | Tablo, ticket |
| Markdown | `--md PATH` | Rapor, pull request, not |
| SARIF | `--sarif PATH` | GitHub code scanning, CI panoları |

Çıkış kodları:

| Kod | Anlam |
|--:|:--|
| `0` | Tarama tamamlandı, bulgu yok |
| `1` | Tarama tamamlandı, en az bir bulgu var |
| `2` | Kullanım, kapsam, hedef veya baseline hatası |
| `130` | `Ctrl+C` ile kesildi |

Her bulgu parametre, konum, teknik, güven, payload, kanıt ve biliniyorsa DBMS
bilgisini içerir. Raporlar hedef URL'sini içerir; paylaşmadan önce gözden geçir.

---

## Kapsam ve yetkilendirme

STYX-VEIN yalnızca **yetkili** testler için tasarlandı.

- `localhost`, `127.0.0.1` ve `::1` ek bayrak olmadan kabul edilir.
- Diğer tüm host'lar **hem** `--authorized` hem de eşleşen `--allow-host`
  olmadan reddedilir.
- `--allow-host` tam host adlarını ve `*.staging.example.test` gibi
  wildcard'ları kabul eder.
- `--turbo` loopback dışında reddedilir.
- `--crawl` başlangıç host ve portunda kalır, yıkıcı görünen yolları atlar.
- Yük testi veya hizmet engelleme özelliği yoktur.

> ⚖️ Yazılı izin olmadan bir sistemi test etmek yasa dışı olabilir. Yetki
> kapsamınızda kalmak sizin sorumluluğunuzdadır.

Güvenlik açığı bildirimi ve sorumlu kullanım için [SECURITY.md](SECURITY.md)
dosyasına bakın.

---

## Performans ve sınırlar

- **Keep-alive bağlantılar** her worker için tek soketi yeniden kullanır.
- **Thread pool** bağımsız parametreleri paralel tarar.
- **Ortak rate limiter** worker başına değil, tüm tarama için geçerlidir.
- **İstek bütçesi** dolduğunda taramayı temiz şekilde durdurur.
- **Yanıt sınırı** yanıt başına 1 MB'dir; redirect'ler takip edilmez.
- **Bir kez yeniden deneme** yalnızca güvenli metotlarda, kapanmış boş
  keep-alive soketinde yapılır.
- **Baseline** üç kez örneklenir; time-based kontrol iki yavaş yanıt ister.
- **Crawl** sayfa, derinlik, hedef sayısı ve ortak istek bütçesiyle sınırlıdır;
  crawl istekleri de toplam istek sayısına dahildir.

Bu sınırlar taramaları laboratuvar ve staging sistemleri için öngörülebilir
tutar. Bilinçli olarak yükseltin, kazara değil.

---

## Proje yapısı

```text
STYX-VEIN/
├── styx_vein/
│   ├── cli.py          # argümanlar, interaktif mod, çıktı bağlantıları
│   ├── crawl.py        # sınırlı same-origin crawl ve form keşfi
│   ├── engine.py       # hedef ayrıştırma, kapsam koruması, tarama motoru
│   ├── http.py         # keep-alive istemci ve proxy desteği
│   ├── payloads.py     # küçük tespit probe'ları ve hata imzaları
│   ├── report.py       # JSON, CSV, Markdown ve SARIF yazıcıları
│   └── ui.py           # banner, renkler, ilerleme ve bulgu tablosu
├── demo/
│   └── vulnerable_server.py   # kasıtlı zafiyetli loopback lab
├── tests/
│   └── test_styx_vein.py      # uçtan uca ve birim testleri
├── .github/workflows/tests.yml
├── pyproject.toml
└── README.md
```

---

## Testler

```console
$ python3 -m unittest discover -s tests -v
```

Test paketi gerçek bir loopback sunucusu başlatır; error, boolean ve time
tespitini, POST gövdelerini, `*` işaretlerini, parametreli güvenli endpoint'i,
crawl keşfini, form taramasını, Basic auth'u, proxy yönlendirmesini, istek
bütçesini, kapsam kurallarını, rapor formatlarını, çoklu hedef raporlarını ve
CLI hatalarını kapsar.

CI aynı paketi Python 3.11, 3.12 ve 3.13 üzerinde çalıştırır.

---

## Sınırlamalar

- Bu bir **sqlmap değildir**. Veri dökmez, dosya okumaz/yazmaz, shell açmaz,
  yetki yükseltmez veya WAF bypass otomasyonu yapmaz.
- Crawler yalnızca statik HTML okur; JavaScript ile oluşturulan linkler, SPA'lar
  ve istemci tarafı rotalar keşfedilmez.
- JavaScript ile gönderilen formları göndermez veya CAPTCHA'ları aşmaz.
- Bulgular çalışma zamanı davranışına bağlıdır. Özel hata sayfaları, cache,
  WAF'ler ve çok dinamik içerik yanlış pozitif/negatif üretebilir.
- Hiçbir tarayıcı kusursuz değildir. Bulguları manuel doğrulama için ipucu
  olarak değerlendirin.
- Demo sunucusu kasıtlı olarak güvensizdir ve yalnızca loopback'e bağlanır.
  Dağıtmayın.

---

## Katkı

Issue ve pull request'ler açıktır. Lütfen:

1. Güçlü bir gerekçe yoksa projeyi bağımlılıksız tutun.
2. Davranış değişiklikleri için test ekleyin veya güncelleyin.
3. PR açmadan önce `python3 -m unittest discover -s tests -v` çalıştırın.
4. Tespiti temkinli tutun; veri çekme veya exploit özelliği eklemeyin.

STYX-VEIN'in kendisindeki güvenlik sorunları için public issue yerine GitHub'ın
özel güvenlik açığı bildirimini kullanın.

---

## Lisans

[MIT](LICENSE) © 2026 raxwqx
