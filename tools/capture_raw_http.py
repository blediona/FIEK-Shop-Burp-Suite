"""
Gjeneron dosjen e dëshmive raw HTTP "para" dhe "pas" rregullimit.

Nis vetë app.py, pastaj app_fixed.py në 127.0.0.1:5000, dërgon TË NJËJTAT
kërkesa sulmuese (T1-T12, N1-N4) përmes socket-it dhe ruan kërkesën dhe
përgjigjen e plotë, me tokenat e maskuar, në:
    evidence/raw_http_para.txt   (app.py)
    evidence/raw_http_pas.txt    (app_fixed.py)

Përdorim:  python3 tools/capture_raw_http.py
Shënim: Burp mbetet vegla zyrtare e testimit; ky skript vetëm i riprodhon
kërkesat që të ketë një shtojcë tekstuale të saktë dhe të përsëritshme.
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST, PORT = "127.0.0.1", 5000


def raw(method, path, headers=None, body=b""):
    headers = dict(headers or {})
    if isinstance(body, str):
        body = body.encode()
    lines = [f"{method} {path} HTTP/1.1", f"Host: {HOST}:{PORT}"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
    with socket.create_connection((HOST, PORT), timeout=10) as s:
        s.sendall(req)
        chunks = []
        while True:
            c = s.recv(65536)
            if not c:
                break
            chunks.append(c)
    resp = b"".join(chunks)
    return req.decode("latin-1"), resp.decode("utf-8", "replace")


def cookie_of(resp):
    m = re.search(r"Set-Cookie: session=([^;\r\n]*)", resp)
    return m.group(1) if m else None


def form(d):
    return urllib.parse.urlencode(d)


FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def mask(text, secrets_):
    for s in secrets_:
        if s and len(s) > 4:
            text = text.replace(s, s[:4] + "****")
    # maskon çdo token të gjatë sesioni (p.sh. te Set-Cookie i versionit të rregulluar)
    text = re.sub(r"(session=)([A-Za-z0-9_\-]{4})[A-Za-z0-9_\-]{8,}", r"\1\2****", text)
    # maskon edhe tokena CSRF në HTML
    text = re.sub(r'(name="csrf_token" value=")([^"]{4})[^"]*"', r'\1\2****"', text)
    return text


def login(user, pw):
    _, r = raw("POST", "/login", FORM, form({"username": user, "password": pw}))
    return cookie_of(r)


def csrf_for(cookie):
    _, r = raw("GET", "/profile", {"Cookie": f"session={cookie}"})
    m = re.search(r'name="csrf_token" value="([^"]+)"', r)
    return m.group(1) if m else ""


def run_suite(fixed):
    out, seen = [], []

    def rec(tid, title, req_resp):
        req, resp = req_resp
        # shkurton trupat e gjatë HTML që shtojca të jetë e lexueshme
        head, _, body = resp.partition("\r\n\r\n")
        if len(body) > 4000:
            body = body[:4000] + "\n...[shkurtuar]..."
        out.append((tid, title, req, head + "\r\n\r\n" + body))

    alice = login("alice", "alice123"); seen.append(alice)
    tok = csrf_for(alice) if fixed else ""
    seen.append(tok)
    A = {"Cookie": f"session={alice}"}

    rec("T1", "IDOR – alice kërkon porosinë 1002 të bob-it", raw("GET", "/api/orders/1002", A))
    bob = login("bob", "bob123"); seen.append(bob)
    rec("T1b", "Referenca për Comparer – bob kërkon porosinë e vet 1002",
        raw("GET", "/api/orders/1002", {"Cookie": f"session={bob}"}))
    rec("T2", "Funksion admin si user (alice)", raw("GET", "/admin/users", A))
    rec("T3", "Atributet e cookie-t te Set-Cookie pas login-it",
        raw("POST", "/login", FORM, form({"username": "alice", "password": "alice123"})))
    rec("T4", "Token i falsifikuar 2:admin (MjphZG1pbg)", raw("GET", "/admin/users", {"Cookie": "session=MjphZG1pbg"}))

    old = login("bob", "bob123"); seen.append(old)
    raw("GET", "/logout", {"Cookie": f"session={old}"})
    rec("T5", "Cookie e vjetër e bob-it pas logout", raw("GET", "/profile", {"Cookie": f"session={old}"}))

    rec("T6", "Mass assignment – role=admin te /register",
        raw("POST", "/register", FORM, form({"username": "mallory", "password": "Passw0rd!", "role": "admin"})))
    cart = {"item": "Laptop", "qty": "-5", "price": "100"}
    if fixed:
        cart["csrf_token"] = tok
    rec("T7", "Sasi negative dhe çmim i ndryshuar te /cart", raw("POST", "/cart", {**FORM, **A}, form(cart)))

    cp = {"code": "WELCOME10", "order_id": "1001"}
    if fixed:
        cp["csrf_token"] = tok
    rec("T8a", "Kuponi – përdorimi i parë", raw("POST", "/coupon", {**FORM, **A}, form(cp)))
    rec("T8b", "Kuponi – përdorimi i dytë (e njëjta kërkesë)", raw("POST", "/coupon", {**FORM, **A}, form(cp)))

    rec("T9", "SQL injection në login (admin'-- )",
        raw("POST", "/login", FORM, "username=admin'--+&password=x"))
    rec("T9b", "Thonjëz e vetme – mesazhi i gabimit", raw("POST", "/login", FORM, "username='&password=x"))
    rec("T10", "Reflected input me shënjues të padëmshëm", raw("GET", "/search?q=test123%3Cb%3E", A))

    boundary = "----BurpBoundary7MA4YWxk"
    parts = []
    if fixed:
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n{tok}\r\n')
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="test.php"\r\n'
                 f'Content-Type: application/x-php\r\n\r\n<?php echo "test123"; ?>\r\n--{boundary}--\r\n')
    rec("T11", "Ngarkim skedari .php", raw("POST", "/upload",
        {"Content-Type": f"multipart/form-data; boundary={boundary}", **A}, "".join(parts)))
    rec("T12", "Header-at e sigurisë dhe CORS me Origin të huaj",
        raw("GET", "/", {"Origin": "https://evil.example", **A}))

    rec("N1", "Stored XSS – username me HTML te /register",
        raw("POST", "/register", FORM, form({"username": "<b>x</b>test123", "password": "Passw0rd!"})))
    for _ in range(5):
        raw("POST", "/login", FORM, form({"username": "bob", "password": "wrong"}))
    rec("N3", "Login i bob-it pas 5 përpjekjeve të gabuara",
        raw("POST", "/login", FORM, form({"username": "bob", "password": "bob123"})))
    t1, t2 = login("alice", "alice123"), login("alice", "alice123")
    seen += [t1, t2]
    out.append(("N4", "Dy kyçje radhazi të alice-s – a ndryshon tokeni?", "",
                f"Token 1: {t1}\nToken 2: {t2}\nI njëjtë: {t1 == t2}\n"
                + ("" if fixed else "(Tokenat lihen të pamaskuar këtu sepse janë thjesht base64 i '2:user'.)")))
    return out, seen


def start(script, tmp):
    env = dict(os.environ, FIEK_DB=os.path.join(tmp, script + ".db"),
               FIEK_UPLOADS=os.path.join(tmp, script + "_up"), FIEK_COOKIE_SECURE="1")
    p = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, script)], env=env,
                         cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection((HOST, PORT), timeout=0.2).close()
            return p
        except OSError:
            time.sleep(0.2)
    p.kill()
    raise SystemExit("serveri nuk u nis në portin 5000 (a është i zënë?)")


def main():
    os.makedirs(os.path.join(ROOT, "evidence"), exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    for script, fname, label, fixed in [("app.py", "raw_http_para.txt", "PARA rregullimit (app.py)", False),
                                        ("app_fixed.py", "raw_http_pas.txt", "PAS rregullimit (app_fixed.py)", True)]:
        with tempfile.TemporaryDirectory() as tmp:
            p = start(script, tmp)
            try:
                items, seen = run_suite(fixed)
            finally:
                p.terminate(); p.wait()
        with open(os.path.join(ROOT, "evidence", fname), "w", encoding="utf-8") as f:
            f.write(f"FIEK Shop – Raw HTTP {label}\nGjeneruar: {stamp}  |  Target: http://{HOST}:{PORT}\n")
            f.write("Tokenat e sesionit dhe CSRF janë maskuar (4 karakteret e para + ****).\n\n")
            for tid, title, req, resp in items:
                f.write("=" * 78 + f"\n[{tid}] {title}\n" + "=" * 78 + "\n")
                if req:
                    f.write("--- KËRKESA ---\n" + mask(req, seen).replace("\r\n", "\n") + "\n")
                body = resp if (tid == "N4" and not fixed) else mask(resp, seen)
                f.write("--- PËRGJIGJA ---\n" + body.replace("\r\n", "\n") + "\n\n")
        print("U shkrua evidence/" + fname)


if __name__ == "__main__":
    main()
