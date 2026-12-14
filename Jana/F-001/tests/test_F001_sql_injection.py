from werkzeug.security import generate_password_hash
from conftest import DEMO, login, post


def test_login_union_injection_cannot_forge_admin_session(client):
    known_hash = generate_password_hash("attacker-pw")
    payload = "x' UNION SELECT 1,'fake','fake@x'," + "'" + known_hash + "','admin' --"
    post(client, "/login", {"identity": payload, "password": "attacker-pw"})
    me = client.get("/api/me")
    assert me.status_code in (301, 302, 401, 403)


def test_search_union_injection_does_not_leak_flag_hashes(as_user):
    c = as_user("maya")
    payload = "zzz' UNION SELECT id, flag_hash, hint, points FROM challenges --"
    r = c.get("/search", query_string={"q": payload})
    body = r.get_data(as_text=True)
    assert "scrypt:" not in body and "pbkdf2:" not in body


def test_legitimate_login_and_search_still_work(client, as_user):
    assert login(client, "maya").status_code == 302
    assert client.get("/api/me").get_json()["username"] == "maya"
    c = as_user("maya")
    assert "Cookie Crumbs" in c.get("/search", query_string={"q": "Cookie"}).get_data(as_text=True)


def test_login_by_email_still_works(client):
    r = post(client, "/login", {"identity": "maya@cyberrange.local", "password": DEMO["maya"]})
    assert r.status_code == 302
    assert client.get("/api/me").get_json()["username"] == "maya"
