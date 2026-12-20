# Screenshot-et e Burp Suite

Këto janë screenshot-et e vërteta të marra në Burp Suite Community 2026.3.3 ndaj
aplikacionit FIEK Shop (app.py i cenueshëm në :5000, app_fixed.py i rregulluar në
:5001 për ritestim). Të njëjtat janë vendosur edhe në dokumentin Word.

| Skedari | Figura në dokument | Çfarë tregon |
|---|---|---|
| 01_target_scope_sitemap | Fig. 2 | Target scope + Site map me të gjitha rrugët |
| 02_comparer_alice_vs_bob | Fig. 5 | Comparer: alice vs bob për porosinë 1002 (IDOR) |
| 03_T2_admin_as_user | Fig. 17 | User i thjeshtë (alice) hap /admin/users (200) |
| 04_T3_set_cookie_no_flags | Fig. 18 | Set-Cookie pa HttpOnly/Secure/SameSite |
| 05_T5_session_after_logout | Fig. 19 | Cookie e bob-it vlen ende (profili 200) |
| 06_N1_stored_xss_admin | Fig. 22 | Stored XSS: username-t me HTML dalin bold te admin |
| 07_T8_coupon_reuse | Fig. 20 | Kuponi WELCOME10 aplikohet sa herë (totali bie) |
| 08_T11_php_upload | Fig. 21 | Ngarkim i test.php (type not checked) |
| 09_N3_intruder_bruteforce | Fig. 9 | Intruder: vetëm bob123 kthen 302 (pa bllokim) |
| 10_N4_sequencer_app_0bits | Fig. 10 | Sequencer app.py: entropi 0 bit (token determinist) |
| 11_fixed_login_secure_cookie_headers | Fig. 26 | Kyçja te app_fixed: cookie e sigurt + header-at |
| 12_T9_retest_invalid_login | Fig. 23 | Ritest SQLi ndaj app_fixed → "Invalid login" |
| 13_T1_retest_404 | Fig. 24 | Ritest IDOR ndaj app_fixed → 404 |
| 14_N4_sequencer_fixed_185bits | Fig. 25 | Sequencer app_fixed: entropi 185 bit (excellent) |

Figurat 1, 3, 4, 6, 7, 8, 11–16 në dokument janë screenshot-et origjinale të grupit
për testet bazë (Proxy, Decoder, Repeater) ndaj app.py.

## Ritestim vizual pas rregullimit (Shtojca B)

Screenshot-e të vërteta të ritestimit ndaj app_fixed.py (:5001) dhe, për Intruder/Comparer, ndaj app.py (:5000).

| Skedari | Figura | Çfarë tregon |
|---|---|---|
| R02_target_scope | B1 | Target → Scope me 127.0.0.1:5000 |
| R01_fixed_login_headers | B2 | Kyçje te app_fixed: token random + HttpOnly/SameSite + CSP/XFO/HSTS |
| R04_T1_idor_404 | B3 | T1 IDOR → 404 |
| R03_T2_admin_403 | B4 | T2 admin si user → 403 |
| R09_T4_forged_token_302 | B5 | T4 token i falsifikuar → 302 /login |
| R05_xss_escaped_t6_t10 | B6 | T10 Reflected XSS i escape-uar + CSP |
| R10_T7_qty_400 | B7 | T7 qty=-5 me CSRF → 400 |
| R06_T9_sqli_invalid | B8 | T9 SQLi → Invalid login |
| R07_N1_register_400 | B9 | N1 stored XSS register → 400 |
| R08_N2_csrf_403 | B10 | N2 POST pa CSRF → 403 |
| R11_N3_bruteforce_429 | B11 | N3 brute force → 429 |
| R12_intruder_results | B12 | Intruder gjen bob123 (302/439) |
| R13_comparer_success_vs_fail | B13 | Comparer: sukses vs dështim |

Shënim: tokenat në screenshot janë vlera të përkohshme të serverit lokal të zhvillimit (llogari demo).

Shënim: në screenshot-et tokenat e sesionit dhe CSRF janë maskuar me kuti të zeza.
