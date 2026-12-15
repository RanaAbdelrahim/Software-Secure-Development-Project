import sqlite3
from conftest import post


def test_non_member_cannot_read_other_team_activity(as_user):
    post(as_user("maya"), "/submit/1", {"flag": "flag{cookie_crumbs}"})
    r = as_user("omar").get("/api/team/1/activity")
    assert r.status_code in (403, 404)


def test_member_can_read_own_team_activity(as_user):
    post(as_user("maya"), "/submit/1", {"flag": "flag{wrong}"})
    r = as_user("maya").get("/api/team/1/activity")
    assert r.status_code == 200 and len(r.get_json()) == 1


def test_correct_flag_is_never_stored_or_exposed_in_plaintext(flask_app, as_user):
    c = as_user("maya")
    post(c, "/submit/1", {"flag": "flag{cookie_crumbs}"})
    stored = sqlite3.connect(flask_app.config["DATABASE"]).execute("SELECT submitted_flag FROM submissions").fetchall()
    assert all("cookie_crumbs" not in (s[0] or "") for s in stored)
    assert "cookie_crumbs" not in c.get("/api/team/1/activity").get_data(as_text=True)
