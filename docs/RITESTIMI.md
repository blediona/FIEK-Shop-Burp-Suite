# Ritestimi – e njëjta kërkesë para dhe pas rregullimit

Metodologjia: çdo kërkesë sulmuese u ruajt në Burp Repeater (një tab për test, me emrin
T1…T12). Pastaj `app.py` u ndal, u nis `app_fixed.py` në të njëjtin port dhe e njëjta
kërkesë u dërgua përsëri. Kërkesat e autentikuara marrin cookie-n e re të sesionit (dhe
`csrf_token` ku duhet), sepse tokeni i vjetër `id:role` nuk ekziston më – ky është vetë
rregullimi i V4. Teksti i plotë raw HTTP është te `evidence/raw_http_para.txt` dhe
`evidence/raw_http_pas.txt`.

| ID | Kërkesa (e njëjtë) | Para (`app.py`) | Pas (`app_fixed.py`) | Mekanizmi që e ndal sulmin |
|----|--------------------|-----------------|----------------------|----------------------------|
| T1 | `GET /api/orders/1002` me cookie të alice-s | 200, `owner: bob` | **404** `not found` | Query `WHERE id=? AND owner=?` – kontroll pronësie në server |
| T2 | `GET /admin/users` me cookie të alice-s | 200, lista e plotë | **403** | Roli lexohet nga DB dhe duhet të jetë `admin` |
| T3 | `POST /login` (alice) – shiko `Set-Cookie` | `session=…; Path=/` | `…; Max-Age=1800; Secure; HttpOnly; SameSite=Lax` | Atributet e cookie-t vendosen në `set_session_cookie` |
| T4 | `GET /admin/users` me `session=MjphZG1pbg` | 200, `alice / admin` | **302 → /login** | Tokeni duhet të ekzistojë në tabelën `sessions`; s'ka rol në cookie |
| T5 | `GET /profile` me cookie të bob-it pas `/logout` | 200, profili | **302 → /login** | `/logout` e fshin rreshtin e sesionit në server |
| T6 | `POST /register … &role=admin` | `role=admin` | `role=user` | Lista e fushave të lejuara; roli vendoset nga serveri |
| T7 | `POST /cart item=Laptop&qty=-5&price=100` | 200, `total=-500.0` | **400** | Sasi 1–10, çmimi nga katalogu; `price` injorohet |
| T8 | `POST /coupon code=WELCOME10&order_id=1001` ×2 | 810.0 → 729.0 | 810.0 → **409** `coupon already used` | `UNIQUE(user_id, code)` në DB + kontroll pronësie |
| T9 | `POST /login username=admin'--+&password=x` | 302, sesion admin | 200 `Invalid login` | Query e parametrizuar + verifikim i hash-it |
| T9b | `POST /login username='&password=x` | 500, query SQL në faqe | 200 `Invalid login` | S'ka konkatenim; gabime gjenerike, debug i fikur |
| T10 | `GET /search?q=test123<b>` | `test123<b>` i paprekur | `test123&lt;b&gt;` | Auto-escape i Jinja + CSP |
| T11 | `POST /upload` me `shell.php` | 200, ruhet dhe shërbehet | **400** `File type not allowed` | Allowlist (png/jpg/pdf) + magic bytes + emër UUID + attachment |
| T12 | `GET /` me `Origin: https://evil.example` | ACAO reflektohet + credentials; pa CSP/XFO/HSTS | Pa ACAO; CSP, XFO, nosniff, HSTS, Referrer-Policy | `security_headers` në `after_request`; `Server: FIEK-Shop` |
| N1 | `POST /register username=<b>x</b>test123` | 200, shfaqet bold te admin | **400** | Validim i username + auto-escape te tabela |
| N2 | `POST /cart` pa `csrf_token` | 200 | **403** | Token CSRF për sesion |
| N3 | Login i bob-it pas 5 dështimeve | 302 | **429** | Bllokim 60 s për (IP, username) |
| N4 | Dy kyçje radhazi të alice-s | i njëjti token `Mjp1c2Vy` | dy tokena të ndryshëm 43-karakterësh | `secrets.token_urlsafe(32)` në çdo login |

Të gjitha rezultatet "pas" janë **negative** (sulmi s'funksionon). Rezultatet janë verifikuar
edhe automatikisht: `python3 -m pytest -v` → 32/32.

## Si ta bësh ritestin në Burp (screenshot "pas")

1. Ndal `app.py` (Ctrl+C) dhe nis `python3 app_fixed.py`.
2. Në shfletuesin e Burp-it kyçu sërish si alice (merr cookie të re).
3. Te çdo tab i Repeater-it: zëvendëso vetëm vlerën e `Cookie: session=` me të renë;
   për POST-et e autentikuara shto `&csrf_token=<vlera nga faqja /profile>`.
   Parametri sulmues (p.sh. `1002`, `qty=-5`, `role=admin`) mbetet **i njëjtë**.
4. Send. Screenshot me kërkesën dhe përgjigjen; thekso parametrin dhe statusin.
5. Për T1, dërgo te Comparer përgjigjen "para" dhe "pas" – dallimi 200 → 404 duket qartë.
