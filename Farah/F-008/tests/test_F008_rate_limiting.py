from conftest import post


def test_flag_submission_is_rate_limited(as_user):
    c = as_user("maya")
    codes = [post(c, "/submit/1", {"flag": f"flag{{guess{i}}}"}).status_code for i in range(30)]
    assert 429 in codes


def test_login_is_rate_limited_per_identity(client):
    codes = [post(client, "/login", {"identity": "admin", "password": f"bad{i}"}).status_code for i in range(30)]
    assert 429 in codes


def test_normal_usage_is_not_blocked(as_user):
    c = as_user("maya")
    codes = [post(c, "/submit/1", {"flag": f"flag{{guess{i}}}"}).status_code for i in range(3)]
    assert 429 not in codes


def test_rate_limit_is_per_user_not_global(as_user):
    a, b = as_user("maya"), as_user("omar")
    for i in range(30):
        post(a, "/submit/1", {"flag": f"flag{{g{i}}}"})
    assert post(b, "/submit/1", {"flag": "flag{once}"}).status_code != 429
