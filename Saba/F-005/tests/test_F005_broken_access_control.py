from conftest import DEMO, post


def test_player_cannot_view_unpublished_challenge(as_user):
    assert as_user("maya").get("/challenge/3").status_code == 404


def test_unpublished_challenge_not_listed_in_competition(as_user):
    html = as_user("maya").get("/competition/1").get_data(as_text=True)
    assert "Team Spirit" not in html and "The Scorekeeper" not in html


def test_api_never_returns_flag_hash(as_user):
    data = as_user("maya").get("/api/challenge/1").get_json()
    assert "flag_hash" not in data
    assert as_user("maya").get("/api/challenge/3").status_code == 404


def test_player_cannot_submit_to_unpublished_challenge(as_user):
    r = post(as_user("maya"), "/submit/3", {"flag": "flag{teams_need_boundaries}"})
    assert r.status_code == 404


def test_author_can_still_see_unpublished_challenges(as_user):
    assert as_user("sara").get("/challenge/3").status_code == 200
    assert "flag_hash" not in as_user("sara").get("/api/challenge/3").get_json()
