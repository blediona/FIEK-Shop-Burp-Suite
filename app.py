"""
FIEK Shop - VERSIONI I CENUESHEM (LAB ONLY)
Lenda: Siguria ne Internet - Projekti 2 (Burp Suite), Opsioni A

PARALAJMERIM: Ky aplikacion permban cenueshmeri TE QELLIMSHME per qellime
mesimore. Ekzekutohet VETEM ne localhost (127.0.0.1) ne nje mjedis te
kontrolluar. Mos e vendos kurre ne internet.

Versioni i rregulluar (pas ritestimit) eshte ne app_fixed.py. Te dy versionet
kane te njejtat rruge dhe te njejtat te dhena fillestare, qe e njejta kerkese
ne Burp Repeater te mund te ridergohet "para" dhe "pas" rregullimit.

Nis me:  python3 app.py
Hapet ne: http://127.0.0.1:5000

Cdo cenueshmeri e planifikuar shenohet ne kod me "VULN Vn" (shih
docs/VULNERABILITIES.md); gjetjet qe nuk ishin ne liste shenohen "EXTRA Nn"
(shih docs/GJETJE_SHTESE.md).
"""
import base64
import os
import sqlite3

from flask import (Flask, g, jsonify, make_response, redirect,
                   render_template_string, request, send_from_directory)

app = Flask(__name__)
DB = os.environ.get("FIEK_DB", "shop.db")
UPLOAD_DIR = os.environ.get("FIEK_UPLOADS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads"))


# ------------------------------------------------------------------ database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    c = sqlite3.connect(DB)
    c.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS orders;
        DROP TABLE IF EXISTS coupons;
        CREATE TABLE users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT, password TEXT, role TEXT, email TEXT);
        CREATE TABLE orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT, item TEXT, qty INTEGER, price REAL, total REAL);
        CREATE TABLE coupons(code TEXT, percent INTEGER);
        """
    )
    # EXTRA N5: fjalekalimet ruhen ne tekst te thjeshte (pa hash).
    users = [("admin", "Admin!2026", "admin", "admin@fiek-shop.local"),
             ("alice", "alice123", "user", "alice@fiek-shop.local"),
             ("bob", "bob123", "user", "bob@fiek-shop.local")]
    c.executemany("INSERT INTO users(username,password,role,email) VALUES(?,?,?,?)", users)
    # porosia 1001 i takon alice-s, 1002 bob-it (objektivi i testit IDOR)
    c.execute("INSERT INTO orders(id,owner,item,qty,price,total) VALUES(1001,'alice','Laptop',1,900,900)")
    c.execute("INSERT INTO orders(id,owner,item,qty,price,total) VALUES(1002,'bob','Phone',2,500,1000)")
    c.execute("INSERT INTO coupons(code,percent) VALUES('WELCOME10',10)")
    c.commit()
    c.close()
    os.makedirs(UPLOAD_DIR, exist_ok=True)


# ------------------------------------------------------------------ session
# VULN V4: tokeni i sesionit eshte vetem base64 i "id:role", pa nenshkrim,
# prandaj dekodohet dhe falsifikohet (Decoder -> Repeater).
# EXTRA N4: tokeni eshte deterministik - i njejti perdorues merr gjithmone
# te njejtin token (zero entropi ne Sequencer, s'ka rotacion pas login-it).
def make_token(uid, role):
    # padding-u hiqet qe cookie te jete base64 i paster (per demo ne Decoder)
    return base64.b64encode(f"{uid}:{role}".encode()).decode().rstrip("=")


def current_user():
    tok = request.cookies.get("session")
    if not tok:
        return None
    try:
        pad = "=" * (-len(tok) % 4)
        uid, role = base64.b64decode(tok + pad).decode().split(":")
        row = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if row:
            # roli merret nga COOKIE-ja, jo nga DB -> ngritje privilegjesh
            return {"id": row["id"], "username": row["username"],
                    "role": role, "email": row["email"]}
    except Exception:
        return None
    return None


# VULN V12: asnje security header (HSTS, CSP, X-Frame-Options, nosniff).
# VULN V12: CORS i lejueshem - reflekton Origin dhe lejon credentials.
@app.after_request
def headers(resp):
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


# Pamja (HTML/CSS/foto) eshte ne templates/ dhe static/.
BASE = """{% extends "layout.html" %}{% block body %}{{ body|safe }}{% endblock %}"""

# Foto sipas artikullit, vetem per pamje.
PHOTOS = {"Laptop": "laptop", "Phone": "phone", "Headphones": "head"}


def photo(item):
    name = PHOTOS.get(item)
    return '<img src="/static/img/%s-1.webp" alt="" width="1200" height="900">' % name if name else ""


def page(body, u=None):
    return render_template_string(BASE, body=body, u=u)


# ------------------------------------------------------------------ routes
@app.route("/")
def home():
    u = current_user()
    # EXTRA N2: format-et POST nuk kane CSRF token.
    return page(render_template_string("""
    {% macro buy(p) %}<form class="buy" action="/cart" method="post">
      <input type="hidden" name="item" value="{{p.item}}">
      <label>Qty <input name="qty" value="1" inputmode="numeric"></label>
      <input type="hidden" name="price" value="{{p.price}}">
      <button>Add to cart & order</button>
    </form>{% endmacro %}
    {% include "home.html" %}
    <div class="tools">
    <div class="panel"><h3>Quick order</h3>
    <form class="row" action="/cart" method="post">
      <label>Item <input name="item" value="Laptop"></label>
      <label>Qty <input name="qty" value="1"></label>
      <label>Price <input name="price" value="900"></label>
      <button>Add to cart & order</button>
    </form></div>
    <div class="panel"><h3>Have a coupon?</h3>
    <form class="row" action="/coupon" method="post">
      <label>Order id <input name="order_id" value="1001"></label>
      <label>Coupon <input name="code" value="WELCOME10"></label>
      <button>Apply coupon</button>
    </form></div>
    </div>
    """), u)


# VULN V9: SQL injection ne fushen username (konkatenim stringu).
# EXTRA N3: asnje kufizim i perpjekjeve (brute force me Intruder).
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        q = "SELECT * FROM users WHERE username='%s' AND password='%s'" % (user, pw)
        try:
            row = db().execute(q).fetchone()
        except Exception as e:
            # VULN V12: gabimi verboz zbulon query-n SQL.
            return page("<pre>DB error: %s\nQuery: %s</pre>" % (e, q)), 500
        if row:
            # EXTRA N4: ID-ja e sesionit NUK rrotullohet; e njejta skeme cdo here.
            resp = make_response(redirect("/profile"))
            # VULN V3: cookie pa atributet HttpOnly, Secure, SameSite.
            resp.set_cookie("session", make_token(row["id"], row["role"]))
            return resp
        return page("<div class='panel msg'><p>Invalid login</p><a href='/login'>back</a></div>")
    return page("""
    <div class="auth"><div class="side"><img src="/static/img/laptop-1.webp" alt="" width="1200" height="900"></div><div class="box">
    <h3>Login</h3>
    <form method="post">
      <label>Username <input name="username"></label>
      <label>Password <input name="password" type="password"></label>
      <button>Login</button>
    </form></div></div>""")


# VULN V6: register kopjon cdo fushe te derguar, perfshire "role".
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        data = request.form.to_dict()
        role = data.get("role", "user")  # sulmuesi mund te dergoje role=admin
        db().execute(
            "INSERT INTO users(username,password,role,email) VALUES(?,?,?,?)",
            (data.get("username"), data.get("password"), role, data.get("email", "")))
        db().commit()
        return page("<div class='panel msg'><p>Registered with role=<b>%s</b></p><a class='btn' href='/login'>login</a></div>" % role)
    return page("""
    <div class="auth"><div class="side"><img src="/static/img/head-1.webp" alt="" width="1200" height="900"></div><div class="box">
    <h3>Register</h3>
    <form method="post">
      <label>Username <input name="username"></label>
      <label>Password <input name="password"></label>
      <label>Email <input name="email"></label>
      <button>Register</button>
    </form></div></div>""")


@app.route("/profile", methods=["GET", "POST"])
def profile():
    u = current_user()
    if not u:
        return redirect("/login")
    # VULN V6: perditesimi i profilit i beson fushes "role" te derguar.
    if request.method == "POST":
        new_role = request.form.get("role", u["role"])
        db().execute("UPDATE users SET role=? WHERE id=?", (new_role, u["id"]))
        db().commit()
        return redirect("/profile")
    orders = db().execute("SELECT id FROM orders WHERE owner=?", (u["username"],)).fetchall()
    links = "".join('<li><a href="/orders/%s">Order %s</a> <a class="btn quiet" href="/api/orders/%s">API</a></li>'
                       % (o["id"], o["id"], o["id"]) for o in orders) or "<li>No orders yet.</li>"
    return page("""
    <div class="page"><h3>Your profile</h3>
    <p class="facts">id=%s username=%s role=%s email=%s</p>
    <h4>Your orders</h4>
    <ul class="orders">%s</ul></div>
    """ % (u["id"], u["username"], u["role"], u["email"], links), u)


# VULN V1: kthen cdo porosi pa kontrolluar pronarin (IDOR / BOLA).
@app.route("/orders/<int:oid>")
def order_html(oid):
    u = current_user()
    if not u:
        return redirect("/login")
    o = db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if not o:
        return page("<div class='panel msg'><p>Not found</p></div>", u), 404
    return page("<div class='page'><h3>Order %s</h3><div class='order'>%s<p class='facts'>owner=%s item=%s qty=%s total=%s</p></div></div>"
                % (o["id"], photo(o["item"]), o["owner"], o["item"], o["qty"], o["total"]), u)


# VULN V1: e njejta, si API JSON.
@app.route("/api/orders/<int:oid>")
def order_api(oid):
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    o = db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if not o:
        return jsonify(error="not found"), 404
    return jsonify(dict(o))


# VULN V2: cdo perdorues i kycur hyn te lista e adminit; roli s'kontrollohet.
# EXTRA N1: username-t shfaqen pa escape -> stored XSS (nga /register).
@app.route("/admin/users")
def admin_users():
    u = current_user()
    if not u:
        return redirect("/login")
    rows = db().execute("SELECT id,username,role,email FROM users").fetchall()
    html = "<div class='page'><h3>Admin: all users</h3><div class='tablebox'><table><tr><th>id<th>user<th>role<th>email</tr>"
    for r in rows:
        html += "<tr><td>%s<td>%s<td>%s<td>%s</tr>" % (r["id"], r["username"], r["role"], r["email"])
    return page(html + "</table></div></div>", u)


# VULN V7: sasia dhe cmimi vijne nga klienti dhe i besohen;
# pranohet sasi negative/zero dhe cmim arbitrar (price tampering).
@app.route("/cart", methods=["POST"])
def cart():
    u = current_user()
    if not u:
        return redirect("/login")
    item = request.form.get("item", "item")
    qty = int(request.form.get("qty", 1))
    price = float(request.form.get("price", 0))
    total = qty * price  # pa validim: qty mund te jete 0 ose negative
    cur = db().execute("INSERT INTO orders(owner,item,qty,price,total) VALUES(?,?,?,?,?)",
                       (u["username"], item, qty, price, total))
    db().commit()
    return page("<div class='panel msg'>%s<p>Order placed: %s x%s = <b>%s</b></p><p>Order id: %s</p></div>"
                % (photo(item), item, qty, total, cur.lastrowid), u)


# VULN V8: kuponi aplikohet pa kufi mbi te njejten porosi (s'ka single-use);
# per me teper s'kontrollohet as kycja dhe as pronari i porosise.
@app.route("/coupon", methods=["POST"])
def coupon():
    code = request.form.get("code", "")
    oid = request.form.get("order_id", type=int)
    row = db().execute("SELECT * FROM coupons WHERE code=?", (code,)).fetchone()
    if not row:
        return jsonify(ok=False, error="invalid coupon")
    o = db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if not o:
        return jsonify(ok=False, error="order not found"), 404
    new_total = round(o["total"] * (100 - row["percent"]) / 100, 2)
    db().execute("UPDATE orders SET total=? WHERE id=?", (new_total, oid))
    db().commit()
    return jsonify(ok=True, code=code, percent=row["percent"], order_id=oid,
                   old_total=o["total"], new_total=new_total)


# VULN V10: query-ja reflektohet pa escape (reflected XSS).
@app.route("/search")
def search():
    u = current_user()
    q = request.args.get("q", "")
    return page("<div class='page'><h3>Search results for: %s</h3><p>No products found.</p></div>" % q, u)


# VULN V11: pranohet cdo tip skedari dhe sherbehet nga i njejti origin
# (p.sh. nje .html i ngarkuar ekzekutohet ne shfletues).
@app.route("/upload", methods=["GET", "POST"])
def upload():
    u = current_user()
    if request.method == "POST":
        f = request.files.get("file")
        if f and f.filename:
            # basename vetem qe lab-i te mos shkruaje jashte dosjes uploads/
            name = os.path.basename(f.filename)
            f.save(os.path.join(UPLOAD_DIR, name))
            return page("<div class='panel msg'><p>Uploaded: <a href='/uploads/%s'>%s</a> (type not checked)</p></div>"
                        % (name, name), u)
    return page('<div class="page"><h3>Upload a file</h3><form class="drop" method="post" enctype="multipart/form-data">'
                '<input type="file" name="file"><button>Upload</button></form></div>', u)


@app.route("/uploads/<path:name>")
def uploaded(name):
    return send_from_directory(UPLOAD_DIR, name)


@app.route("/logout")
def logout():
    # VULN V5: cookie-ja e vjeter nuk invalidohet ne server,
    # prandaj nje token i kapur vazhdon te punoje pas logout.
    resp = make_response(redirect("/"))
    resp.delete_cookie("session")
    return resp


if __name__ == "__main__":
    init_db()
    # VULN V12: debug mode zbulon stack trace te klienti.
    app.run(host="127.0.0.1", port=5000, debug=True)
