"""
Teste regresioni te sigurise: per cdo cenueshmeri V1-V12 dhe gjetje shtese N1-N5
verifikohet qe ekziston ne app.py ("para") dhe NUK ekziston ne app_fixed.py ("pas").

Ekzekuto:  python3 -m pytest -v
Keto teste NUK zevendesojne demonstrimin ne Burp Suite; jane kontroll i shpejte
qe rregullimet funksionojne dhe qe nuk kthehen mbrapsht.
"""
import base64
import io

from conftest import csrf, login


def b64(s):
    return base64.b64encode(s.encode()).decode().rstrip("=")


# ---------------------------------------------------------------- V1 IDOR
def test_v1_idor_vulnerable(vuln):
    login(vuln, "alice", "alice123")
    r = vuln.get("/api/orders/1002")
    assert r.status_code == 200 and r.json["owner"] == "bob"


def test_v1_idor_fixed(fixed):
    login(fixed, "alice", "alice123")
    assert fixed.get("/api/orders/1002").status_code == 404
    assert fixed.get("/orders/1002").status_code == 404
    assert fixed.get("/api/orders/1001").json["owner"] == "alice"


# ---------------------------------------------------------------- V2 admin function
def test_v2_admin_vulnerable(vuln):
    login(vuln, "alice", "alice123")
    r = vuln.get("/admin/users")
    assert r.status_code == 200 and b"Admin: all users" in r.data


def test_v2_admin_fixed(fixed):
    login(fixed, "alice", "alice123")
    assert fixed.get("/admin/users").status_code == 403
    fixed.get("/logout")
    login(fixed, "admin", "Admin!2026")
    assert fixed.get("/admin/users").status_code == 200


# ---------------------------------------------------------------- V3 cookie flags
def test_v3_cookie_flags_vulnerable(vuln):
    r = vuln.post("/login", data={"username": "alice", "password": "alice123"})
    sc = r.headers["Set-Cookie"]
    assert "HttpOnly" not in sc and "SameSite" not in sc and "Secure" not in sc


def test_v3_cookie_flags_fixed(fixed):
    r = fixed.post("/login", data={"username": "alice", "password": "alice123"})
    sc = r.headers["Set-Cookie"]
    assert "HttpOnly" in sc and "SameSite=Lax" in sc and "Max-Age" in sc


# ---------------------------------------------------------------- V4 forged token
def test_v4_forged_token_vulnerable(vuln):
    vuln.set_cookie("session", b64("2:admin"))
    r = vuln.get("/admin/users")
    assert r.status_code == 200 and b"(alice / admin)" in r.data


def test_v4_forged_token_fixed(fixed):
    fixed.set_cookie("session", b64("2:admin"))
    r = fixed.get("/admin/users")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")


# ---------------------------------------------------------------- V5 logout
def test_v5_logout_vulnerable(vuln):
    tok = login(vuln, "alice", "alice123")
    vuln.get("/logout")
    vuln.set_cookie("session", tok)
    assert vuln.get("/profile").status_code == 200


def test_v5_logout_fixed(fixed):
    tok = login(fixed, "alice", "alice123")
    fixed.get("/logout")
    fixed.set_cookie("session", tok)
    assert fixed.get("/profile").status_code == 302


# ---------------------------------------------------------------- V6 mass assignment
def test_v6_mass_assignment_vulnerable(vuln):
    r = vuln.post("/register", data={"username": "mallory", "password": "x", "role": "admin"})
    assert b"role=<b>admin</b>" in r.data
    login(vuln, "alice", "alice123")
    vuln.post("/profile", data={"role": "admin"})
    # roli ruhet ne DB; ne kycjen e radhes tokeni del "2:admin"
    assert login(vuln, "alice", "alice123") == b64("2:admin")


def test_v6_mass_assignment_fixed(fixed):
    r = fixed.post("/register", data={"username": "mallory", "password": "Passw0rd!", "role": "admin"})
    assert b"role=<b>user</b>" in r.data
    login(fixed, "alice", "alice123")
    fixed.post("/profile", data={"role": "admin", "csrf_token": csrf(fixed)})
    assert b"role=user" in fixed.get("/profile").data


# ---------------------------------------------------------------- V7 business logic
def test_v7_cart_vulnerable(vuln):
    login(vuln, "alice", "alice123")
    r = vuln.post("/cart", data={"item": "Laptop", "qty": "-5", "price": "100"})
    assert b"-500.0" in r.data
    r = vuln.post("/cart", data={"item": "Laptop", "qty": "1", "price": "1"})
    assert b"<b>1.0</b>" in r.data


def test_v7_cart_fixed(fixed):
    login(fixed, "alice", "alice123")
    t = csrf(fixed)
    assert fixed.post("/cart", data={"item": "Laptop", "qty": "-5", "csrf_token": t}).status_code == 400
    assert fixed.post("/cart", data={"item": "Laptop", "qty": "0", "csrf_token": t}).status_code == 400
    r = fixed.post("/cart", data={"item": "Laptop", "qty": "1", "price": "1", "csrf_token": t})
    assert r.status_code == 200 and b"<b>900.0</b>" in r.data   # cmimi nga serveri


# ---------------------------------------------------------------- V8 coupon reuse
def test_v8_coupon_vulnerable(vuln):
    login(vuln, "alice", "alice123")
    a = vuln.post("/coupon", data={"code": "WELCOME10", "order_id": "1001"}).json
    b = vuln.post("/coupon", data={"code": "WELCOME10", "order_id": "1001"}).json
    assert a["new_total"] == 810.0 and b["new_total"] == 729.0


def test_v8_coupon_fixed(fixed):
    login(fixed, "alice", "alice123")
    t = csrf(fixed)
    a = fixed.post("/coupon", data={"code": "WELCOME10", "order_id": "1001", "csrf_token": t})
    b = fixed.post("/coupon", data={"code": "WELCOME10", "order_id": "1001", "csrf_token": t})
    assert a.json["new_total"] == 810.0 and b.status_code == 409
    c = fixed.post("/coupon", data={"code": "WELCOME10", "order_id": "1002", "csrf_token": t})
    assert c.status_code in (404, 409)


# ---------------------------------------------------------------- V9 SQLi
def test_v9_sqli_vulnerable(vuln):
    r = vuln.post("/login", data={"username": "admin'-- ", "password": "x"})
    assert r.status_code == 302 and vuln.get_cookie("session").value == b64("1:admin")


def test_v9_sqli_fixed(fixed):
    r = fixed.post("/login", data={"username": "admin'-- ", "password": "x"})
    assert r.status_code == 200 and b"Invalid login" in r.data


# ---------------------------------------------------------------- V10 reflected XSS
def test_v10_xss_vulnerable(vuln):
    r = vuln.get("/search?q=test123<b>")
    assert b"test123<b>" in r.data


def test_v10_xss_fixed(fixed):
    r = fixed.get("/search?q=test123<b>")
    assert b"test123&lt;b&gt;" in r.data and b"test123<b>" not in r.data


# ---------------------------------------------------------------- V11 upload
def test_v11_upload_vulnerable(vuln):
    r = vuln.post("/upload", data={"file": (io.BytesIO(b"<script>alert(1)</script>"), "x.html")},
                  content_type="multipart/form-data")
    assert b"Uploaded" in r.data
    served = vuln.get("/uploads/x.html")
    assert served.mimetype == "text/html" and b"<script>" in served.data


def test_v11_upload_fixed(fixed):
    login(fixed, "alice", "alice123")
    t = csrf(fixed)
    bad = fixed.post("/upload", data={"csrf_token": t,
                                      "file": (io.BytesIO(b"<?php system($_GET[c]); ?>"), "shell.php")},
                     content_type="multipart/form-data")
    assert bad.status_code == 400
    fake = fixed.post("/upload", data={"csrf_token": t, "file": (io.BytesIO(b"<html>"), "x.png")},
                      content_type="multipart/form-data")
    assert fake.status_code == 400          # prapashtese e lejuar, por permbajtje jo PNG
    ok = fixed.post("/upload", data={"csrf_token": t,
                                     "file": (io.BytesIO(b"\x89PNG\r\n\x1a\n0000"), "pic.png")},
                    content_type="multipart/form-data")
    assert ok.status_code == 200 and b"pic.png" not in ok.data   # emer i rastesishem


# ---------------------------------------------------------------- V12 configuration
def test_v12_config_vulnerable(vuln):
    r = vuln.get("/", headers={"Origin": "https://evil.example"})
    assert "Content-Security-Policy" not in r.headers
    assert r.headers["Access-Control-Allow-Origin"] == "https://evil.example"
    assert r.headers["Access-Control-Allow-Credentials"] == "true"
    err = vuln.post("/login", data={"username": "'", "password": "x"})
    assert err.status_code == 500 and b"SELECT * FROM users" in err.data


def test_v12_config_fixed(fixed):
    r = fixed.get("/", headers={"Origin": "https://evil.example"})
    for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
              "Strict-Transport-Security"):
        assert h in r.headers
    assert "Access-Control-Allow-Origin" not in r.headers
    err = fixed.post("/login", data={"username": "'", "password": "x"})
    assert b"SELECT" not in err.data


# ================================================================ gjetje shtese
def test_n1_stored_xss_vulnerable(vuln):
    vuln.post("/register", data={"username": "<img src=x onerror=alert(1)>", "password": "x"})
    login(vuln, "admin", "Admin!2026")
    assert b"<img src=x onerror=alert(1)>" in vuln.get("/admin/users").data


def test_n1_stored_xss_fixed(fixed):
    r = fixed.post("/register", data={"username": "<img src=x onerror=alert(1)>", "password": "Passw0rd!"})
    assert r.status_code == 400   # username vetem shkronja/shifra; dhe admin page ben escape


def test_n2_csrf_vulnerable(vuln):
    login(vuln, "alice", "alice123")
    assert b"csrf" not in vuln.get("/").data.lower()
    assert vuln.post("/cart", data={"item": "Phone", "qty": "1", "price": "500"}).status_code == 200


def test_n2_csrf_fixed(fixed):
    login(fixed, "alice", "alice123")
    r = fixed.post("/cart", data={"item": "Phone", "qty": "1"})   # pa csrf_token
    assert r.status_code == 403


def test_n3_bruteforce_vulnerable(vuln):
    for _ in range(10):
        assert vuln.post("/login", data={"username": "bob", "password": "wrong"}).status_code == 200
    assert vuln.post("/login", data={"username": "bob", "password": "bob123"}).status_code == 302


def test_n3_bruteforce_fixed(fixed):
    for _ in range(5):
        fixed.post("/login", data={"username": "bob", "password": "wrong"})
    r = fixed.post("/login", data={"username": "bob", "password": "bob123"})
    assert r.status_code == 429          # i bllokuar edhe me fjalekalimin e sakte


def test_n4_token_predictable_vulnerable(vuln):
    t1 = login(vuln, "alice", "alice123")
    t2 = login(vuln, "alice", "alice123")
    assert t1 == t2 == b64("2:user")


def test_n4_token_random_fixed(fixed):
    t1 = login(fixed, "alice", "alice123")
    t2 = login(fixed, "alice", "alice123")
    assert t1 != t2 and len(t1) >= 40
