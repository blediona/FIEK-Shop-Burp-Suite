"""
FIEK Shop - VERSIONI I RREGULLUAR (pas testimit me Burp Suite)
Lenda: Siguria ne Internet - Projekti 2 (Burp Suite), Opsioni A

Ky skedar ka TE NJEJTAT rruge, porosi dhe llogari si app.py, por me
rregullimet e implementuara. Qellimi: e njejta kerkese e ruajtur ne Burp
Repeater dergohet ndaj app.py ("para") dhe pastaj ndaj app_fixed.py ("pas").

Nis me:  python3 app_fixed.py        (ndal app.py me pare: te dy perdorin portin 5000)
Hapet ne: http://127.0.0.1:5000

Cdo rregullim shenohet me "FIX Vn" / "FIX Nn" qe te lidhet me listen.
"""
import os
import secrets
import sqlite3
import time
import uuid

from flask import (Flask, abort, g, jsonify, make_response, redirect,
                   render_template_string, request, send_from_directory)
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)
DB = os.environ.get("FIEK_DB", "shop_fixed.db")
UPLOAD_DIR = os.environ.get("FIEK_UPLOADS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads_fixed"))
# FIX V11: kufiri i madhesise se kerkeses (1 MB)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024
# FIX V3: Secure mund te fiket VETEM per lab-in me FIEK_COOKIE_SECURE=0
# (nese shfletuesi refuzon cookie Secure mbi http://127.0.0.1).
COOKIE_SECURE = os.environ.get("FIEK_COOKIE_SECURE", "1") == "1"
SESSION_TTL = 30 * 60            # 30 minuta
LOGIN_MAX_FAILS = 5              # FIX N3
LOGIN_LOCK_SECONDS = 60

# FIX V7: cmimet jane te serverit; klienti zgjedh vetem artikullin dhe sasine.
CATALOG = {"Laptop": 900.0, "Phone": 500.0, "Headphones": 80.0}
MAX_QTY = 10

# FIX V11: lista e lejuar e tipeve + "magic bytes" te permbajtjes
ALLOWED_UPLOADS = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".pdf": (b"%PDF-",),
}

# FIX V12: mos zbulo versionet e serverit ne header-in Server
WSGIRequestHandler.server_version = "FIEK-Shop"
WSGIRequestHandler.sys_version = ""

_failed_logins = {}  # (ip, username) -> [numri, koha_e_bllokimit]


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
        DROP TABLE IF EXISTS coupon_uses;
        DROP TABLE IF EXISTS sessions;
        CREATE TABLE users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user','admin')),
            email TEXT);
        CREATE TABLE orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL, item TEXT NOT NULL,
            qty INTEGER NOT NULL CHECK(qty > 0),
            price REAL NOT NULL, total REAL NOT NULL);
        CREATE TABLE coupons(code TEXT PRIMARY KEY, percent INTEGER);
        CREATE TABLE coupon_uses(
            user_id INTEGER NOT NULL, code TEXT NOT NULL, order_id INTEGER NOT NULL,
            UNIQUE(user_id, code));
        CREATE TABLE sessions(
            token TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
            csrf TEXT NOT NULL, expires REAL NOT NULL);
        """
    )
    # FIX N5: fjalekalimet ruhen si hash (PBKDF2/scrypt nga werkzeug)
    users = [("admin", "Admin!2026", "admin", "admin@fiek-shop.local"),
             ("alice", "alice123", "user", "alice@fiek-shop.local"),
             ("bob", "bob123", "user", "bob@fiek-shop.local")]
    c.executemany("INSERT INTO users(username,password_hash,role,email) VALUES(?,?,?,?)",
                  [(u, generate_password_hash(p), r, e) for u, p, r, e in users])
    c.execute("INSERT INTO orders(id,owner,item,qty,price,total) VALUES(1001,'alice','Laptop',1,900,900)")
    c.execute("INSERT INTO orders(id,owner,item,qty,price,total) VALUES(1002,'bob','Phone',2,500,1000)")
    c.execute("INSERT INTO coupons(code,percent) VALUES('WELCOME10',10)")
    c.commit()
    c.close()
    os.makedirs(UPLOAD_DIR, exist_ok=True)


# ------------------------------------------------------------------ session
# FIX V4 + N4: tokeni eshte 256 bit i rastesishem (secrets), ruhet ne server,
# nuk mban asnje informate (as id, as rol) dhe krijohet i ri ne cdo login.
def create_session(user_id):
    token = secrets.token_urlsafe(32)
    db().execute("INSERT INTO sessions(token,user_id,csrf,expires) VALUES(?,?,?,?)",
                 (token, user_id, secrets.token_urlsafe(32), time.time() + SESSION_TTL))
    db().commit()
    return token


def current_user():
    tok = request.cookies.get("session")
    if not tok:
        return None
    row = db().execute(
        "SELECT u.id, u.username, u.role, u.email, s.csrf, s.expires "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token=?", (tok,)).fetchone()
    if not row or row["expires"] < time.time():
        return None
    # FIX V4: roli merret nga DB, jo nga cookie
    return dict(row)


def set_session_cookie(resp, token):
    # FIX V3: HttpOnly, Secure, SameSite=Lax dhe afat skadimi
    resp.set_cookie("session", token, httponly=True, secure=COOKIE_SECURE,
                    samesite="Lax", max_age=SESSION_TTL, path="/")


def login_required(u):
    if not u:
        abort(redirect("/login"))


def check_csrf(u):
    # FIX N2: cdo POST i autentikuar kerkon tokenin CSRF te sesionit
    sent = request.form.get("csrf_token", "")
    if not u or not secrets.compare_digest(sent, u["csrf"]):
        abort(403, "CSRF token missing or invalid")


# FIX V12: security headers + asnje CORS i hapur (pa Access-Control-Allow-*)
@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # HSTS ka efekt vetem mbi HTTPS; vendoset qe te jete gati per deployment
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# FIX V12: gabime gjenerike, pa query, pa stack trace
@app.errorhandler(500)
def server_error(e):
    return page("<p>Something went wrong. Please try again later.</p>"), 500


@app.errorhandler(403)
def forbidden(e):
    if request.path.startswith("/api/") or request.path == "/coupon":
        return jsonify(error="forbidden"), 403
    return page("<p>403 Forbidden</p>", current_user()), 403


@app.errorhandler(413)
def too_large(e):
    return page("<p>File too large (max 1 MB)</p>", current_user()), 413


# FIX V10/N1: Jinja auto-escaping; vlerat kalojne si variabla, jo me "%"
BASE = """
<!doctype html><title>FIEK Shop</title>
<body style="font-family:sans-serif;max-width:720px;margin:2em auto">
<h2>FIEK Shop {% if u %}<small>({{u.username}} / {{u.role}})</small>{% endif %}</h2>
<p>
<a href="/">Home</a> |
<a href="/login">Login</a> |
<a href="/register">Register</a> |
<a href="/profile">Profile</a> |
<a href="/upload">Upload</a> |
<a href="/admin/users">Admin</a> |
<a href="/logout">Logout</a>
</p><hr>{{ body }}</body>
"""


def page(body, u=None, **ctx):
    """body eshte template Jinja; te dhenat e perdoruesit kalojne ne ctx (escape automatik)."""
    inner = Markup(render_template_string(body, u=u, **ctx))  # inner eshte tashme i escape-uar
    return render_template_string(BASE, body=inner, u=u)


# ------------------------------------------------------------------ routes
@app.route("/")
def home():
    u = current_user()
    return page("""
    <h3>Products</h3>
    <ul>{% for name, p in catalog.items() %}<li>{{name}} - {{p|int}}</li>{% endfor %}</ul>
    {% if u %}
    <form action="/cart" method="post">
      <input type="hidden" name="csrf_token" value="{{u.csrf}}">
      Item: <select name="item">{% for name in catalog %}<option>{{name}}</option>{% endfor %}</select>
      Qty: <input name="qty" value="1" type="number" min="1" max="{{max_qty}}">
      <button>Add to cart & order</button>
    </form>
    <form action="/coupon" method="post">
      <input type="hidden" name="csrf_token" value="{{u.csrf}}">
      Order id: <input name="order_id">
      Coupon: <input name="code" value="WELCOME10">
      <button>Apply coupon</button>
    </form>
    {% else %}<p><a href="/login">Log in</a> to order.</p>{% endif %}
    <form action="/search" method="get">
      Search: <input name="q"><button>Search</button>
    </form>
    """, u, catalog=CATALOG, max_qty=MAX_QTY)


# FIX V9: query e parametrizuar + verifikim i hash-it
# FIX N3: bllokim i perkohshem pas 5 deshtimeve per (IP, username)
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        key = (request.remote_addr, user.lower())
        count, locked_until = _failed_logins.get(key, (0, 0))
        if locked_until > time.time():
            return page("<p>Too many failed attempts. Try again later.</p>"), 429
        row = db().execute("SELECT * FROM users WHERE username=?", (user,)).fetchone()
        if row and check_password_hash(row["password_hash"], pw):
            _failed_logins.pop(key, None)
            # FIX N4: token i ri ne cdo login (rotacion i ID-se se sesionit)
            old = request.cookies.get("session")
            if old:
                db().execute("DELETE FROM sessions WHERE token=?", (old,))
            resp = make_response(redirect("/profile"))
            set_session_cookie(resp, create_session(row["id"]))
            return resp
        count += 1
        _failed_logins[key] = (count, time.time() + LOGIN_LOCK_SECONDS if count >= LOGIN_MAX_FAILS else 0)
        # mesazh i njejte per username/fjalekalim te gabuar (pa enumerim)
        return page("<p>Invalid login</p><a href='/login'>back</a>")
    return page("""
    <h3>Login</h3>
    <form method="post">
      Username: <input name="username"><br><br>
      Password: <input name="password" type="password"><br><br>
      <button>Login</button>
    </form>""")


# FIX V6: vetem fushat e lejuara; roli caktohet nga serveri ("user")
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()
        if not (3 <= len(username) <= 32) or not username.isalnum():
            return page("<p>Username must be 3-32 letters/digits.</p>"), 400
        if len(password) < 8:
            return page("<p>Password must have at least 8 characters.</p>"), 400
        try:
            db().execute("INSERT INTO users(username,password_hash,role,email) VALUES(?,?,'user',?)",
                         (username, generate_password_hash(password), email))
            db().commit()
        except sqlite3.IntegrityError:
            return page("<p>Username already taken.</p>"), 409
        return page("<p>Registered with role=<b>user</b></p><a href='/login'>login</a>")
    return page("""
    <h3>Register</h3>
    <form method="post">
      Username: <input name="username"><br><br>
      Password: <input name="password" type="password"><br><br>
      Email: <input name="email"><br><br>
      <button>Register</button>
    </form>""")


@app.route("/profile", methods=["GET", "POST"])
def profile():
    u = current_user()
    login_required(u)
    if request.method == "POST":
        check_csrf(u)
        # FIX V6: vetem email-i mund te ndryshohet; "role" injorohet
        email = request.form.get("email", u["email"]).strip()
        db().execute("UPDATE users SET email=? WHERE id=?", (email, u["id"]))
        db().commit()
        return redirect("/profile")
    orders = db().execute("SELECT id FROM orders WHERE owner=?", (u["username"],)).fetchall()
    return page("""
    <h3>Your profile</h3>
    <p>id={{u.id}} username={{u.username}} role={{u.role}} email={{u.email}}</p>
    <form method="post">
      <input type="hidden" name="csrf_token" value="{{u.csrf}}">
      Email: <input name="email" value="{{u.email}}"> <button>Save</button>
    </form>
    <h4>Your orders</h4>
    <p>{% for o in orders %}<a href="/orders/{{o.id}}">Order {{o.id}}</a> (<a href="/api/orders/{{o.id}}">API</a>) {% else %}No orders yet.{% endfor %}</p>
    """, u, orders=orders)


def own_order(u, oid):
    # FIX V1: kontrolli i pronesise ne server; 404 per te mos konfirmuar ekzistencen
    return db().execute("SELECT * FROM orders WHERE id=? AND owner=?", (oid, u["username"])).fetchone()


@app.route("/orders/<int:oid>")
def order_html(oid):
    u = current_user()
    login_required(u)
    o = own_order(u, oid)
    if not o:
        return page("<p>Not found</p>", u), 404
    return page("<h3>Order {{o.id}}</h3><p>owner={{o.owner}} item={{o.item}} qty={{o.qty}} total={{o.total}}</p>", u, o=o)


@app.route("/api/orders/<int:oid>")
def order_api(oid):
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    o = own_order(u, oid)
    if not o:
        return jsonify(error="not found"), 404
    return jsonify(dict(o))


# FIX V2: kontrolli i rolit (nga DB) ne server; FIX N1: escape ne tabele
@app.route("/admin/users")
def admin_users():
    u = current_user()
    login_required(u)
    if u["role"] != "admin":
        abort(403)
    rows = db().execute("SELECT id,username,role,email FROM users").fetchall()
    return page("""<h3>Admin: all users</h3><table border=1><tr><th>id<th>user<th>role<th>email</tr>
    {% for r in rows %}<tr><td>{{r.id}}<td>{{r.username}}<td>{{r.role}}<td>{{r.email}}</tr>{% endfor %}
    </table>""", u, rows=rows)


# FIX V7: artikull nga katalogu, sasi e plote 1..10, cmimi nga serveri
@app.route("/cart", methods=["POST"])
def cart():
    u = current_user()
    login_required(u)
    check_csrf(u)
    item = request.form.get("item", "")
    try:
        qty = int(request.form.get("qty", ""))
    except ValueError:
        qty = 0
    if item not in CATALOG or not (1 <= qty <= MAX_QTY):
        return page("<p>Invalid item or quantity (1-{{m}}).</p>", u, m=MAX_QTY), 400
    price = CATALOG[item]          # cdo "price" i derguar nga klienti injorohet
    total = qty * price
    cur = db().execute("INSERT INTO orders(owner,item,qty,price,total) VALUES(?,?,?,?,?)",
                       (u["username"], item, qty, price, total))
    db().commit()
    return page("<p>Order placed: {{i}} x{{q}} = <b>{{t}}</b></p><p>Order id: {{oid}}</p>",
                u, i=item, q=qty, t=total, oid=cur.lastrowid)


# FIX V8: kerkon kycje + CSRF, kontrollon pronarin e porosise dhe
# lejon nje perdorim per perdorues (UNIQUE(user_id, code) ne DB).
@app.route("/coupon", methods=["POST"])
def coupon():
    u = current_user()
    if not u:
        return jsonify(ok=False, error="login required"), 401
    check_csrf(u)
    code = request.form.get("code", "")
    oid = request.form.get("order_id", type=int)
    row = db().execute("SELECT * FROM coupons WHERE code=?", (code,)).fetchone()
    if not row:
        return jsonify(ok=False, error="invalid coupon"), 400
    o = own_order(u, oid) if oid else None
    if not o:
        return jsonify(ok=False, error="order not found"), 404
    try:
        db().execute("INSERT INTO coupon_uses(user_id,code,order_id) VALUES(?,?,?)", (u["id"], code, oid))
    except sqlite3.IntegrityError:
        return jsonify(ok=False, error="coupon already used"), 409
    new_total = round(o["total"] * (100 - row["percent"]) / 100, 2)
    db().execute("UPDATE orders SET total=? WHERE id=?", (new_total, oid))
    db().commit()
    return jsonify(ok=True, code=code, percent=row["percent"], order_id=oid,
                   old_total=o["total"], new_total=new_total)


# FIX V10: q kalon si variabel ne template -> auto-escape (+ CSP si mbrojtje e dyte)
@app.route("/search")
def search():
    u = current_user()
    q = request.args.get("q", "")
    return page("<h3>Search results for: {{q}}</h3><p>No products found.</p>", u, q=q)


# FIX V11: vetem perdorues te kycur, lista e lejuar e prapashtesave,
# kontroll i magic bytes, emer i rastesishem, sherbim si shkarkim (attachment).
@app.route("/upload", methods=["GET", "POST"])
def upload():
    u = current_user()
    login_required(u)
    if request.method == "POST":
        check_csrf(u)
        f = request.files.get("file")
        if not f or not f.filename:
            return page("<p>No file.</p>", u), 400
        ext = os.path.splitext(f.filename)[1].lower()
        head = f.stream.read(8)
        f.stream.seek(0)
        if ext not in ALLOWED_UPLOADS or not any(head.startswith(m) for m in ALLOWED_UPLOADS[ext]):
            return page("<p>File type not allowed (png, jpg, pdf only).</p>", u), 400
        name = uuid.uuid4().hex + ext
        f.save(os.path.join(UPLOAD_DIR, name))
        return page("<p>Uploaded as <a href='/uploads/{{n}}'>{{n}}</a></p>", u, n=name)
    return page("""<form method="post" enctype="multipart/form-data">
      <input type="hidden" name="csrf_token" value="{{u.csrf}}">
      <input type="file" name="file" accept=".png,.jpg,.jpeg,.pdf"><button>Upload</button></form>""", u)


@app.route("/uploads/<name>")
def uploaded(name):
    u = current_user()
    login_required(u)
    return send_from_directory(UPLOAD_DIR, name, as_attachment=True)


# FIX V5: sesioni fshihet ne server, jo vetem cookie ne shfletues
@app.route("/logout")
def logout():
    tok = request.cookies.get("session")
    if tok:
        db().execute("DELETE FROM sessions WHERE token=?", (tok,))
        db().commit()
    resp = make_response(redirect("/"))
    resp.delete_cookie("session", path="/")
    return resp


if __name__ == "__main__":
    init_db()
    # FIX V12: debug i fikur
    app.run(host="127.0.0.1", port=5000, debug=False)
