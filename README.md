# FIEK Shop – Testimi i sigurisë me Burp Suite (Opsioni A)

Lënda: **Siguria në Internet** – Projekti 2, FIEK, Universiteti i Prishtinës
Grupi: Blediona Aliu · Blert Sylejmani · Blerta Latifi

FIEK Shop është një dyqan i vogël online (Flask + SQLite) i ndërtuar me ndihmën e
një agjenti AI, me **dobësi të qëllimshme** për t'u testuar me Burp Suite. Repository-ja
përmban versionin e cenueshëm, versionin e rregulluar, listën e cenueshmërive të
shkruar para testimit, prompt-et, testet e regresionit dhe dëshmitë raw HTTP.

> **PARALAJMËRIM:** `app.py` përmban dobësi reale. Ekzekutohet VETËM në
> `127.0.0.1`, në një mjedis të kontrolluar. Mos e vendos kurrë në internet.

## Struktura

| Skedari | Përmbajtja |
|---|---|
| `app.py` | Versioni **i cenueshëm** (12 dobësi të planifikuara V1–V12 + gjetjet shtesë N1–N5) |
| `app_fixed.py` | Versioni **i rregulluar** – të njëjtat rrugë, llogari dhe porosi, për ritestim në Repeater |
| `docs/VULNERABILITIES.md` | Lista e 12 cenueshmërive, e shkruar **para** testimit, me statusin pas Burp-it |
| `docs/GJETJE_SHTESE.md` | Gjetjet që **nuk** ishin në listë (raportohen veçmas, sipas kërkesës) |
| `docs/RITESTIMI.md` | Tabela para/pas për çdo rregullim, me mekanizmin që e ndal sulmin |
| `docs/Burp_Guida_Hapat.md` | Udhëzuesi hap pas hapi për screenshot-et në Burp (zinxhirët e moduleve) |
| `docs/PROMPTS.md` | Prompt-et e përdorura për ndërtimin dhe rregullimin me AI |
| `tests/` | 32 teste automatike të regresionit me pytest për versionin fillestar dhe versionin e rregulluar |
| `evidence/` | Kërkesat dhe përgjigjet raw HTTP para dhe pas rregullimit |
| `evidence/screenshots/` | 27 screenshot-e nga Burp Suite që dokumentojnë testimin dhe ritestimin |

## Nisja

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

python3 app.py          # versioni i cenueshëm  -> http://127.0.0.1:5000
# Ctrl+C, pastaj:
python3 app_fixed.py    # versioni i rregulluar -> http://127.0.0.1:5000
```

Të dy versionet përdorin portin 5000 si parazgjedhje.
Gjatë dokumentimit vizual të ritestimit, versioni fillestar
është përdorur në portin 5000 dhe versioni i rregulluar
në portin 5001. Çdo nisje e rikrijon bazën e të dhënave.

Nëse shfletuesi i Burp-it nuk e ruan cookie-n `Secure` mbi `http://127.0.0.1`,
nise versionin e rregulluar me `FIEK_COOKIE_SECURE=0 python3 app_fixed.py`
(vetëm për lab; në prodhim aplikacioni duhet të jetë pas HTTPS).

## Llogaritë e testimit

| username | password | roli | porosia |
|---|---|---|---|
| admin | Admin!2026 | admin | – |
| alice | alice123 | user | 1001 |
| bob | bob123 | user | 1002 |

Testi i autorizimit bëhet me dy llogari: **alice** dhe **bob**.

## Rrjedha e biznesit që testohet

Kyçja → profili → shikimi i porosisë → porosi e re (`/cart`) → aplikimi i kuponit
(`/coupon`). Në sjellje normale një përdorues sheh dhe ndryshon vetëm porositë e veta,
çmimi vendoset nga serveri, kuponi përdoret një herë dhe vetëm admini hyn te `/admin/users`.

## Verifikimi

Projekti përmban 32 teste automatike të regresionit,
të realizuara me pytest, prej të cilave 16 i përkasin
versionit fillestar dhe 16 versionit të rregulluar.

Për ekzekutimin e testeve automatike:

```bash
python3 -m pytest -v
```

Dëshmitë e testimit manual me Burp Suite gjenden në:

- `evidence/raw_http_para.txt` – Trafiku HTTP para rregullimit.
- `evidence/raw_http_pas.txt` – Trafiku HTTP pas rregullimit.
- `evidence/screenshots/` – Dëshmitë vizuale të testimit dhe ritestimit.
- `docs/RITESTIMI.md` – Krahasimi i rezultateve para dhe pas rregullimit.

Gjetja N5 është identifikuar përmes rishikimit të kodit burimor.

## Modulet e përdorura të Burp Suite

| Moduli | Qëllimi |
|---|---|
| Target | Përcaktimi i scope-it dhe hartimi i aplikacionit |
| Proxy | Kapja dhe analizimi i trafikut HTTP |
| Repeater | Testimi manual dhe verifikimi i rregullimeve |
| Decoder | Analizimi i të dhënave të koduara |
| Comparer | Krahasimi i kërkesave dhe përgjigjeve HTTP |
| Intruder | Testimi i kontrolluar i autentikimit |
| Sequencer | Analizimi i rastësisë së tokenave të sesionit |

## Metodologjia

Testimi është realizuar në një ambient lokal të kontrolluar,
sipas kërkesave të Opsionit A të projektit.

- 12 cenueshmëri të planifikuara në 6 kategori.
- 5 gjetje shtesë të dokumentuara veçmas.
- Klasifikimi sipas OWASP Top 10:2021 dhe OWASP WSTG.
- Vlerësimi i rrezikut sipas CVSS v3.1.
- Implementimi i rregullimeve dhe dokumentimi i ritestimit.

## Përmbledhje e rezultateve

| | Para (`app.py`) | Pas (`app_fixed.py`) |
|---|---|---|
| Cenueshmëri të planifikuara (V1–V12) | 12/12 të konfirmuara | 12/12 të bllokuara |
| Gjetje shtesë (N1–N5) | 5 (4 me Burp, 1 me rishikim kodi) | 5/5 të rregulluara |
| Gjetja kryesore | V9 SQLi në login – CVSS 9.1 | „Invalid login” |
