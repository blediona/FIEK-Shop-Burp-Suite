# Gjetje shtesë (jashtë listës së planifikuar)

Sipas kërkesës së Opsionit A, cenueshmëritë që u gjetën gjatë testimit por **nuk**
ishin në `VULNERABILITIES.md` raportohen veçmas. Në kod shënohen me `EXTRA Nn`.

| ID | Kategoria / OWASP | WSTG | Ku | Si u gjet | CVSS v3.1 |
|----|-------------------|------|----|-----------|-----------|
| N1 | Input validation / A03 – **Stored XSS** | WSTG-INPV-02 | `/register` → `/admin/users` | Repeater: username me HTML; faqja admin e shfaq pa escape | 8.2 E lartë |
| N2 | Authorization / A01 – **Mungesë CSRF** | WSTG-SESS-05 | `/cart`, `/profile`, `/coupon` | Proxy: format POST s'kanë token; Repeater: kërkesa pranohet pa asnjë token | 4.3 E mesme |
| N3 | Authentication / A07 – **Pa mbrojtje nga brute force** | WSTG-ATHN-03 | `/login` | Intruder (Sniper, listë e vogël fjalëkalimesh për bob): asnjë bllokim, gjatësia/statusi 302 tregon fjalëkalimin | 6.5 E mesme |
| N4 | Session / A07 – **Token deterministik, pa rotacion** | WSTG-SESS-01, SESS-03 | `make_token`, `/login` | Sequencer (manual load) + dy kyçje radhazi: i njëjti token, entropi efektive 0 | 4.8 E mesme |
| N5 | Cryptographic failures / A02 – **Fjalëkalime në tekst të thjeshtë** | – (rishikim kodi) | `init_db`, `/register` | Rishikim i kodit; s'konfirmohet drejtpërdrejt me Burp | 4.1 E mesme |

## Vektorët CVSS

| ID | Vektori |
|----|---------|
| N1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N` – admini e hap faqen; cookie pa HttpOnly mund të vidhet |
| N2 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` |
| N3 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| N4 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| N5 | `CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N` – kërkon qasje në DB (ose SQLi V9) |

## Detaje

**N1 – Stored XSS te faqja admin.** `/register` pranon çdo username dhe `/admin/users`
e ndërton tabelën me `%` në vend të template-it, pa escape. Për provë përdoret shënjues
i padëmshëm, p.sh. `username=<b>x</b>test123`; në faqen admin teksti del bold.
Kombinuar me V3 (cookie pa HttpOnly), një sulmues pa llogari mund të vjedhë sesionin e
administratorit kur ai hap listën e përdoruesve.
*Rregullimi:* username vetëm shkronja/shifra (3–32) dhe tabela përmes Jinja me auto-escape.

**N2 – Mungesë CSRF.** Asnjë formë POST nuk ka token dhe cookie s'ka SameSite, prandaj
një faqe e huaj mund të bëjë porosi ose të ndryshojë profilin në emër të përdoruesit të kyçur.
*Rregullimi:* token CSRF për sesion, i kontrolluar me `secrets.compare_digest` në çdo POST
të autentikuar; SameSite=Lax si mbrojtje e dytë. Ritest: e njëjta kërkesë pa token → 403.

**N3 – Brute force.** `/login` nuk numëron përpjekjet. Me Intruder (vetëm në lab, Opsioni A)
fjalëkalimi `bob123` gjendet nga një listë e shkurtër; përgjigjja e saktë dallohet nga
statusi 302 dhe gjatësia.
*Rregullimi:* pas 5 dështimesh për (IP, username) kyçja bllokohet 60 s dhe kthen 429,
edhe me fjalëkalimin e saktë.

**N4 – Token deterministik.** Tokeni është gjithmonë `base64("id:role")`, pra i njëjtë në
çdo kyçje dhe i parashikueshëm për çdo ID. Sequencer (Manual load me disa tokena të
mbledhur) tregon entropi praktikisht zero. Lidhet me V4, por është problem më vete:
edhe sikur të nënshkruhej, ID-ja e sesionit s'rrotullohet pas kyçjes (session fixation).
*Rregullimi:* `secrets.token_urlsafe(32)` i ri në çdo login, i ruajtur në tabelën `sessions`.

**N5 – Fjalëkalime në tekst të thjeshtë.** Kolona `password` ruan fjalëkalimin siç është;
çdo rrjedhje e DB-së (p.sh. përmes V9) i zbulon menjëherë.
*Rregullimi:* `werkzeug.security.generate_password_hash` / `check_password_hash`.
