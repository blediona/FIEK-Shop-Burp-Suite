# Guida praktike: testet në Burp Suite (FIEK Shop)

Aplikacioni punon në `http://127.0.0.1:5000` në Kali. Shfletuesi i brendshëm i Burp-it
kalon përmes Proxy-t. Llogaritë: `admin / Admin!2026`, `alice / alice123` (porosia 1001),
`bob / bob123` (porosia 1002).

Për çdo test: hipoteza shkruhet **para** veprimit; screenshot-i tregon modulin ku u bë
ndryshimi, kërkesën dhe përgjigjen, me parametrin e ndryshuar të theksuar (Burp:
selekto tekstin → djathtas → *Highlight*). Maskoji tokenat para dorëzimit.

Këshillë për Repeater: nëse editori "ngec" me tekst të selektuar, kliko një herë në një
rresht, shtyp End, pastaj bëj ndryshimin. Butoni Send është lart majtas.

---

## Hapi 0 – Scope dhe Site map  *(kërkesa: hapi 1)*

1. Target → Scope settings → Add → `http://127.0.0.1:5000`. Proxy → "Show only in-scope items".
2. Lundro në të gjitha faqet si alice (Home, Profile, Order, Upload, Search, Admin).
3. Target → Site map: duhet të shihen `/login`, `/profile`, `/orders/1001`,
   `/api/orders/1001`, `/cart`, `/coupon`, `/search`, `/upload`, `/admin/users`, `/logout`.
   **[SS-0a: Scope]  [SS-0b: Site map i plotë]**

## Hapi 1 – Kapja e rrjedhës në Proxy  *(kërkesa: hapi 2)*

Rrjedha: login → profile → porosia → porosi e re → kupon. Për secilën kërkesë shpjego:
metodën, URL-në, header-at (Host, Content-Type, Cookie), cookie-n `session` dhe parametrat.

| Kërkesa | Metoda / URL | Parametrat | Cookie/Token |
|---|---|---|---|
| Kyçja | `POST /login` | `username`, `password` (form-urlencoded) | Përgjigja: `Set-Cookie: session=Mjp1c2Vy` (base64 i `2:user`) |
| Profili | `GET /profile` | – | `Cookie: session=…` |
| Porosia | `GET /api/orders/1001` | ID në path | `Cookie: session=…` |
| Porosi e re | `POST /cart` | `item`, `qty`, `price` | `Cookie: session=…`, pa CSRF token |
| Kuponi | `POST /coupon` | `code`, `order_id` | s'kërkon fare cookie |

**[SS-1: Proxy → HTTP history me të gjitha kërkesat e rrjedhës]**

---

## Zinxhiri 1 – IDOR me dy llogari: Proxy → Repeater → Comparer  (T1, V1)

Hipoteza: alice s'duhet të hapë porosinë 1002 të bob-it; pritet 403/404.

1. Proxy → HTTP history: `GET /api/orders/1001` (alice) → Send to Repeater.
2. Ndrysho vetëm `1001 → 1002`; cookie mbetet e alice-s. Send → 200, `owner: bob`.
   **[SS-2: Repeater, 1002 i theksuar, përgjigja owner=bob]**
3. Kyçu si **bob** (dritare private ose logout/login) dhe kap `GET /api/orders/1002`
   me cookie-n e bob-it → 200.
4. Djathtas mbi përgjigjen e alice-s → *Send to Comparer*; po ashtu përgjigjen e bob-it.
   Comparer → Words. **[SS-3: Comparer: alice→1002 vs bob→1002 – përgjigje identike]**

Konkluzioni: përgjigjja që merr alice për porosinë e bob-it është identike me atë që merr
vetë pronari → serveri s'kontrollon pronësinë (BOLA). *Kërkesa thotë qartë që
autorizimi të krahasohet me dy llogari; krahasimi 1001 vs 1002 nga e njëjta llogari nuk mjafton.*

## Zinxhiri 2 – Ngritje privilegjesh: Proxy → Decoder → Repeater  (T4, V4)

1. Merr cookie-n e alice-s nga Proxy (`Mjp1c2Vy`).
2. Decoder: Decode as Base64 → `2:user`. **[SS-4]**
3. Ndrysho në `2:admin` → Encode as Base64 → `MjphZG1pbg==` (hiqe `==`). **[SS-5]**
4. Repeater: `GET /admin/users` me `Cookie: session=MjphZG1pbg` → 200, `(alice / admin)`. **[SS-6]**

## Zinxhiri 3 – Brute force: Proxy → Intruder → Comparer  (N3) *(Opsioni A e lejon)*

1. Kap një `POST /login` me `username=bob&password=x` → Send to Intruder.
2. Pozicion vetëm te vlera e `password`. Payloads → Simple list:
   `123456, password, bob, bob1, bob12, bob123, qwerty` (listë e vogël, vetëm lab).
3. Start attack → kolona Status/Length: vetëm `bob123` jep **302**. **[SS-7: Intruder results]**
4. Dërgo te Comparer përgjigjen 200 dhe atë 302. **[SS-8]**
5. Opsionale: e njëjta me `GET /api/orders/§1001§`, Numbers 1000–1005 (IDOR me varg).

## Zinxhiri 4 – Rastësia e tokenit: Proxy → Sequencer  (N4) *(live capture lejohet për A)*

1. Djathtas mbi `POST /login` (alice) → Send to Sequencer.
2. Token location: cookie `session`. Start live capture (~200 tokena) → Analyze.
3. Rezultati: të gjithë tokenat janë identikë (`Mjp1c2Vy`) → entropi efektive 0. **[SS-9]**
4. Pas rregullimit (app_fixed.py) e njëjta analizë jep entropi të lartë. **[SS-9b]**

---

## Testet e tjera (një tab Repeater për secilin)

| Test | Ndryshimi në kërkesë | Pritet | Screenshot |
|---|---|---|---|
| T2 / V2 | `GET /admin/users` me cookie të alice-s (pa falsifikim) | 403 | SS-10 |
| T3 / V3 | Shiko `Set-Cookie` te përgjigjja e `POST /login` | HttpOnly, Secure, SameSite | SS-11 |
| T5 / V5 | Kopjo cookie-n e bob-it → `/logout` → ridërgo `GET /profile` me cookie-n e vjetër | 302 → /login | SS-12 |
| T6 / V6 | `POST /register` me `username=mallory&password=x&role=admin` | role=user | SS-13 |
| T7 / V7 | `POST /cart` me `qty=-5&price=100`; pastaj `qty=1&price=1` | refuzim | SS-14 |
| T8 / V8 | `POST /coupon` me `code=WELCOME10&order_id=1001`, Send **dy herë** | herën e dytë refuzim | SS-15 (dy përgjigjet: 810 → 729) |
| T9 / V9 | `POST /login` me `username=admin'--+&password=x` | Invalid login | SS-16 |
| T9b / V12 | `POST /login` me `username='` | gabim gjenerik | SS-17 |
| T10 / V10 | `GET /search?q=test123<b>` (shënjues i padëmshëm) | `&lt;b&gt;` | SS-18 |
| T11 / V11 | `POST /upload` me skedar `test.php` (përmbajtja `<?php echo "test123"; ?>`) | refuzim | SS-19 |
| T12 / V12 | `GET /` me header të shtuar `Origin: https://evil.example` | pa ACAO, me CSP/XFO/HSTS | SS-20 |
| N1 | `POST /register` me `username=<b>x</b>test123`, pastaj si admin `GET /admin/users` | escape | SS-21 |
| N2 | `POST /cart` – trego që forma s'ka `csrf_token` dhe kërkesa pranohet | 403 | SS-22 |

## Ritestimi (pas rregullimit)

Shih `RITESTIMI.md`. Ndal `app.py`, nis `app_fixed.py`, kyçu sërish, ndrysho vetëm
cookie-n (dhe shto `csrf_token` te POST-et), dhe ridërgo **të njëjtat** tab-e Repeater.
Për secilin test: screenshot "pas" pranë atij "para". **[SS-R1 … SS-R12]**

## Dëshmitë

- Proxy → HTTP history → selekto të gjitha → djathtas → *Save items* (ruaj me datë/orë).
- Teksti raw HTTP për shtojcën: `evidence/raw_http_para.txt` dhe `raw_http_pas.txt`
  (ose kopjo nga Repeater: djathtas → *Copy to file*).
