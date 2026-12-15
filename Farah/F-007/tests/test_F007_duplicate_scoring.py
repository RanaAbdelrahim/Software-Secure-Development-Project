import sqlite3, threading
from conftest import post


def _score(flask_app, team_id=1):
    return sqlite3.connect(flask_app.config["DATABASE"]).execute(
        "SELECT COALESCE(SUM(points_awarded),0), COUNT(*) FROM solves WHERE team_id=?", (team_id,)).fetchone()


def test_repeated_correct_flag_awards_points_only_once(flask_app, as_user):
    c = as_user("maya")
    for _ in range(3):
        post(c, "/submit/1", {"flag": "flag{cookie_crumbs}"})
    assert _score(flask_app) == (100, 1)


def test_concurrent_correct_submissions_score_once(flask_app):
    from conftest import login
    results = []
    flask_app.test_client().get("/login")
    def worker():
        c = flask_app.test_client(); login(c, "maya")
        results.append(post(c, "/submit/1", {"flag": "flag{cookie_crumbs}"}).status_code)
    threads = [threading.Thread(target=worker) for _ in range(6)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert _score(flask_app) == (100, 1)


def test_different_challenges_both_score(flask_app, as_user):
    c = as_user("maya")
    post(c, "/submit/1", {"flag": "flag{cookie_crumbs}"})
    post(c, "/submit/2", {"flag": "flag{metadata_matters}"})
    assert _score(flask_app) == (250, 2)
