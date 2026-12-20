"""Ngarkon te dy versionet (app.py dhe app_fixed.py) me DB te perkohshme."""
import importlib.util
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name, filename, tmp):
    os.environ["FIEK_DB"] = os.path.join(tmp, name + ".db")
    os.environ["FIEK_UPLOADS"] = os.path.join(tmp, name + "_uploads")
    os.environ["FIEK_COOKIE_SECURE"] = "0"  # test client perdor http
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, filename))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    mod.init_db()
    mod.app.config["TESTING"] = True
    return mod


@pytest.fixture
def vuln(tmp_path):
    return _load("fiek_vuln", "app.py", str(tmp_path)).app.test_client()


@pytest.fixture
def fixed(tmp_path):
    mod = _load("fiek_fixed", "app_fixed.py", str(tmp_path))
    mod._failed_logins.clear()
    return mod.app.test_client()


def login(client, user, pw):
    r = client.post("/login", data={"username": user, "password": pw})
    assert r.status_code == 302, r.data
    return client.get_cookie("session").value


def csrf(client):
    m = re.search(rb'name="csrf_token" value="([^"]+)"', client.get("/profile").data)
    return m.group(1).decode()
