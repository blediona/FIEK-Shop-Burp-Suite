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
| `templates/`, `static/` | Pamja e dyqanit (HTML, CSS, fonti dhe fotot e gjeneruara në 3D), e përbashkët për të dy versionet |
| `docs/VULNERABILITIES.md` | Lista e 12 cenueshmërive, e shkruar **para** testimit, me statusin pas Burp-it |
| `docs/GJETJE_SHTESE.md` | Gjetjet që **nuk** ishin në listë (raportohen veçmas, sipas kërkesës) |
| `docs/RITESTIMI.md` | Tabela para/pas për çdo rregullim, me mekanizmin që e ndal sulmin |
| `docs/Burp_Guida_Hapat.md` | Udhëzuesi hap pas hapi për screenshot-et në Burp (zinxhirët e moduleve) |
| `docs/PROMPTS.md` | Prompt-et e përdorura për ndërtimin dhe rregullimin me AI |
| `tests/` | Teste automatike (pytest): çdo dobësi ekziston te `app.py` dhe mungon te `app_fixed.py` |
| `tools/capture_raw_http.py` | Riprodhon kërkesat sulmuese dhe shkruan shtojcën raw HTTP |
| `evidence/` | `raw_http_para.txt` dhe `raw_http_pas.txt` (tokenat të maskuar) |

## Nisja

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

python3 app.py          # versioni i cenueshëm  -> http://127.0.0.1:5000
# Ctrl+C, pastaj:
python3 app_fixed.py    # versioni i rregulluar -> http://127.0.0.1:5000
```

Të dy përdorin portin 5000, prandaj kërkesat e ruajtura në Burp Repeater ridërgohen
pa ndryshim te versioni i rregulluar. Çdo nisje e rikrijon bazën e të dhënave.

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

```bash
python3 -m pytest -v                 # 32 teste: 16 "para" + 16 "pas"
python3 tools/capture_raw_http.py    # rigjeneron evidence/*.txt
```

## Përmbledhje e rezultateve

| | Para (`app.py`) | Pas (`app_fixed.py`) |
|---|---|---|
| Cenueshmëri të planifikuara (V1–V12) | 12/12 të konfirmuara | 12/12 të bllokuara |
| Gjetje shtesë (N1–N5) | 5 (4 me Burp, 1 me rishikim kodi) | 5/5 të rregulluara |
| Gjetja kryesore | V9 SQLi në login – CVSS 9.1 | „Invalid login” |
