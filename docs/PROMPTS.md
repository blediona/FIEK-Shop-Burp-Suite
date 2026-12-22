# Prompt-et e përdorura (ndërtim me AI – Opsioni A)

Sipas kërkesave, aplikacioni u ndërtua dhe u rregullua me ndihmën e një asistenti AI.
Më poshtë janë prompt-et kryesore, në rendin e punës.

## Faza 1 – Ndërtimi i versionit të cenueshëm (`app.py`)

1. "Ndertomi nje aplikacion ueb te vogel ne Flask me SQLite qe ka login, dy role
   (user dhe admin), nje databaze dhe nje rrjedhe biznesi 'shiko dhe bej porosi'.
   Mbaje ne nje skedar te vetem app.py qe nis ne 127.0.0.1:5000."

2. "Shto me qellim cenueshmeri mesimore ne te pakten 6 kategori: Authorization
   (IDOR dhe mungese kontrolli ne nivel funksioni), Session (cookie pa flags,
   token i falsifikueshem, pa invalidim pas logout), Business logic (sasi
   negative, price tampering, perdorim i perseritur i kuponit), Input validation
   (SQL injection, reflected XSS, upload pa kontroll tipi), Configuration
   (mungese security headers, CORS i gabuar, debug leak) dhe API (mass
   assignment me fushen role)."

3. "Beje tokenin e sesionit base64 te 'id:role' pa nenshkrim, qe te mund te
   dekodohet ne Burp Decoder, te ndryshohet roli dhe te ri-enkodohet ne Repeater."

4. "Shto llogari te gatshme: admin, alice (porosia 1001) dhe bob (porosia 1002)
   qe ta demonstrojme testin e autorizimit me dy llogari."

5. "Shkruaj listen e cenueshmerive te planifikuara ne nje skedar VULNERABILITIES.md
   me tabele qe permban ID, kategorine OWASP dhe vendin ne kod."

## Faza 2 – Rishikimi, gjetjet shtesë dhe rregullimi (`app_fixed.py`)

6. "Te PDF-i jane kerkesat e projektit ne siguri; kontrollo a jane implementuar te
   gjitha ne projekt dhe ne dokumentim; nese jo, kryeji. Rishikoje projektin qe te
   jete profesional."

7. (Rezultati i rishikimit) "Bëje kuponin të aplikohet realisht mbi porosinë dhe
   upload-in ta ruajë skedarin, që V8 dhe V11 të demonstrohen me efekt të dukshëm.
   Shëno në kod gjetjet që s'ishin në listë (stored XSS, CSRF, brute force, token
   deterministik, fjalëkalime pa hash) si EXTRA dhe raportoji veçmas."

8. "Krijo app_fixed.py me të njëjtat rrugë, llogari dhe porosi, ku çdo dobësi
   rregullohet në server (kontroll pronësie, rol nga DB, sesione të rastësishme në
   server, CSRF, query të parametrizuara, hash, validim, allowlist për upload,
   security headers, pa debug), që e njëjta kërkesë në Repeater të ridërgohet para/pas."

9. "Shkruaj teste pytest që provojnë çdo dobësi te app.py dhe mungesën e saj te
   app_fixed.py, dhe një skript që gjeneron shtojcën raw HTTP me tokenat e maskuar."

## Faza 3 – Pamja (`templates/`, `static/`)

10. "Rregulloje pamjen e aplikacionit që të duket si një dyqan i vërtetë elektronike,
    me foto reale, përshkrime dhe të dhëna për produktet, duke u bazuar në UI-në e një
    dyqani ekzistues. Mos ndrysho asgjë në logjikë."

> Shënim: kodi i gjeneruar nga AI u kontrollua manualisht dhe çdo dobësi u konfirmua
> me Burp Suite; testet automatike janë kontroll shtesë, jo zëvendësim i Burp-it.
