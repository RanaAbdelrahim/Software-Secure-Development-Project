from conftest import post


def test_player_cannot_promote_self_to_admin(as_user):
    c = as_user("maya")
    post(c, "/profile", {"email": "maya@cyberrange.local", "role": "admin"})
    assert c.get("/api/me").get_json()["role"] == "player"
    assert c.get("/manage").status_code == 403


def test_player_cannot_promote_self_to_author(as_user):
    c = as_user("omar")
    post(c, "/profile", {"email": "omar@cyberrange.local", "role": "author"})
    assert c.get("/api/me").get_json()["role"] == "player"


def test_player_can_still_update_own_email(as_user):
    c = as_user("maya")
    post(c, "/profile", {"email": "new-maya@cyberrange.local"})
    assert c.get("/api/me").get_json()["email"] == "new-maya@cyberrange.local"
