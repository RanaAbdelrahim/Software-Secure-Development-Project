from conftest import login


def _logged_in(flask_app):
    c = flask_app.test_client(); login(c, "maya"); return c


def test_profile_post_without_csrf_token_is_rejected(flask_app):
    c = _logged_in(flask_app)
    r = c.post("/profile", data={"email": "attacker@evil.test"})
    assert r.status_code in (400, 403)
    assert c.get("/api/me").get_json()["email"] == "maya@cyberrange.local"


def test_flag_submission_without_csrf_token_is_rejected(flask_app):
    c = _logged_in(flask_app)
    r = c.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    assert r.status_code in (400, 403)


def test_team_join_and_login_require_csrf_token(flask_app):
    c = _logged_in(flask_app)
    assert c.post("/team/join", data={"team_id": 2, "invite_code": "PACKET-2026"}).status_code in (400, 403)
    assert flask_app.test_client().post("/login", data={"identity": "maya", "password": "MayaPass!2026"}).status_code in (400, 403)


def test_wrong_csrf_token_rejected_and_correct_one_accepted(flask_app):
    c = _logged_in(flask_app)
    assert c.post("/profile", data={"email": "a@b.io", "csrf_token": "wrong"}).status_code in (400, 403)
    with c.session_transaction() as s:
        tok = s.setdefault("csrf_token", "tok-123")
    assert c.post("/profile", data={"email": "a@b.io", "csrf_token": tok}).status_code == 302


def test_rendered_forms_contain_csrf_token(flask_app):
    c = _logged_in(flask_app)
    assert 'name="csrf_token"' in c.get("/profile").get_data(as_text=True)
    assert 'name="csrf_token"' in c.get("/challenge/1").get_data(as_text=True)
