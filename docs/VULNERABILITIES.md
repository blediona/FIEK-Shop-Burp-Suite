# Lista e cenueshmerive te planifikuara (Opsioni A)

Sipas kerkesave te projektit, para testimit e kemi shkruar listen e cenueshmerive
qe i kemi lene me qellim ne kod. Burp Suite duhet ta konfirmoje ose ta hedhe
poshte secilen. Aplikacioni: **FIEK Shop** (Flask + SQLite), vetem ne localhost.

| # | ID | Kategoria / OWASP | Vendi ne kod | Pershkrimi i shkurter |
|---|----|-------------------|--------------|-----------------------|
| 1 | V1 | Authorization / A01 (IDOR) | `/orders/<id>`, `/api/orders/<id>` | Kthen cdo porosi pa kontrolluar pronarin |
| 2 | V2 | Authorization / A01 (Broken Function Level) | `/admin/users` | Cdo perdorues i kycur hyn te lista e adminit; roli nuk kontrollohet |
| 3 | V3 | Session / A07 | `set_cookie("session", ...)` | Cookie pa HttpOnly, Secure, SameSite |
| 4 | V4 | Session / A07 (forgeable token) | `make_token` | Tokeni eshte base64 i "id:role", pa nenshkrim; falsifikohet |
| 5 | V5 | Session / A07 (no invalidation) | `/logout` | Tokeni i vjeter vlen edhe pas logout (s'ka invalidim ne server) |
| 6 | V6 | API / A08 (Mass assignment) | `/register`, `/profile` | Pranon fushen `role` nga klienti (role=admin) |
| 7 | V7 | Business logic / A04 | `/cart` | Pranon sasi negative/zero dhe cmim nga klienti (price tampering) |
| 8 | V8 | Business logic / A04 | `/coupon` | Kuponi perdoret pa kufi (s'ka single-use) |
| 9 | V9 | Input validation / A03 (SQLi) | `/login` | SQL injection ne username (konkatenim stringu) |
| 10 | V10 | Input validation / A03 (Reflected XSS) | `/search` | Query-ja reflektohet pa escape |
| 11 | V11 | Input validation / A05 (Unrestricted upload) | `/upload` | Pranon cdo tip skedari |
| 12 | V12 | Configuration / A05 | `after_request`, `debug=True` | Mungojne security headers (HSTS, CSP, X-Frame-Options); CORS reflekton Origin me credentials; debug leak i stack trace |

Kategorite e mbuluara: Authorization, Session, Business logic, Input validation,
Configuration, API, 6 nga 6 kategorite e tabeles se kerkesave.

## Llogarite e testimit
- `admin / Admin!2026` (role=admin)
- `alice / alice123` (role=user) - porosia 1001
- `bob / bob123` (role=user) - porosia 1002

Testi i autorizimit behet me alice dhe bob.

---

## Statusi pas testimit me Burp Suite

> Tabela e mesiperme eshte lista origjinale, e shkruar para testimit dhe e lene pa
> ndryshim. Kjo pjese u shtua pasi Burp e konfirmoi ose e hodhi poshte secilen.
> Gjetjet qe nuk ishin ne liste jane te ndara ne `GJETJE_SHTESE.md`.

| ID | OWASP WSTG | Moduli kryesor ne Burp | Burp | CVSS v3.1 | Rregulluar ne `app_fixed.py` |
|----|-----------|------------------------|------|-----------|------------------------------|
| V1 | WSTG-ATHZ-04 | Proxy → Repeater → Comparer (alice vs bob) | Konfirmuar | 6.5 E mesme | Po – kontroll pronesie, 404 |
| V2 | WSTG-ATHZ-02 | Repeater | Konfirmuar | 6.5 E mesme | Po – roli nga DB, 403 |
| V3 | WSTG-SESS-02 | Proxy (Set-Cookie) | Konfirmuar | 4.2 E mesme | Po – HttpOnly, Secure, SameSite=Lax, Max-Age |
| V4 | WSTG-SESS-01 | Proxy → Decoder → Repeater | Konfirmuar | 8.1 E larte | Po – token i rastesishem 256-bit ne server |
| V5 | WSTG-SESS-06 | Repeater | Konfirmuar | 4.8 E mesme | Po – sesioni fshihet ne server |
| V6 | WSTG-INPV-20 | Repeater | Konfirmuar | 9.1 Kritike | Po – lista e fushave te lejuara |
| V7 | WSTG-BUSL-01 | Repeater | Konfirmuar | 6.5 E mesme | Po – cmimi nga katalogu, qty 1–10 |
| V8 | WSTG-BUSL-05 | Repeater (2 dergime) | Konfirmuar | 5.3 E mesme | Po – UNIQUE(user, code) + pronesi |
| V9 | WSTG-INPV-05 | Repeater | Konfirmuar | 9.1 Kritike | Po – query e parametrizuar + hash |
| V10 | WSTG-INPV-01 | Repeater | Konfirmuar | 6.1 E mesme | Po – auto-escape + CSP |
| V11 | WSTG-BUSL-08/09 | Repeater (multipart) | Konfirmuar | 6.1 E mesme | Po – allowlist + magic bytes + emer i rastesishem |
| V12 | WSTG-CONF-07/12, CLNT-07, ERRH-01 | Proxy / Repeater | Konfirmuar | 6.5 E mesme | Po – header-a, pa CORS, pa debug |

Asnje element i listes nuk u hodh poshte: te 12 u konfirmuan ne versionin e
cenueshem dhe te 12 dhane rezultat negativ ne ritestim (shih `RITESTIMI.md`).
