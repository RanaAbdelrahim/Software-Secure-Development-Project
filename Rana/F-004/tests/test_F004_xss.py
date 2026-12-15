from conftest import post

XSS = "<script>alert('xss')</script>"


def test_announcement_html_is_escaped_on_dashboard(as_user):
    post(as_user("sara"), "/manage/announcement", {"title": XSS, "body": XSS})
    body = as_user("maya").get("/dashboard").get_data(as_text=True)
    assert XSS not in body
    assert "&lt;script&gt;" in body


def test_challenge_description_html_is_escaped(as_user):
    sara = as_user("sara")
    post(sara, "/manage/new", {"title": "XSS", "category": "Web", "description": XSS, "points": "5",
                               "flag": "flag{x}", "hint": "h"}, content_type="multipart/form-data")
    maya = as_user("maya")
    html = maya.get("/challenge/5").get_data(as_text=True)
    assert XSS not in html


def test_search_query_is_not_reflected_as_html(as_user):
    r = as_user("maya").get("/search", query_string={"q": "'><script>alert(1)</script>"})
    assert "<script>alert(1)</script>" not in r.get_data(as_text=True)


def test_username_and_team_html_is_escaped(client, as_user):
    c = client
    post(c, "/register", {"username": "<img src=x onerror=alert(1)>", "email": "e@x.io", "password": "longenough1"})
    post(c, "/team/join", {"team_id": "1", "invite_code": "NULL-2026"})
    html = as_user("maya").get("/team/1").get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" not in html


def test_template_expressions_in_user_content_are_not_evaluated(flask_app, as_user):
    post(as_user("sara"), "/manage/announcement", {"title": "{{7*7}}", "body": "{{config['SECRET_KEY']}}"})
    body = as_user("maya").get("/dashboard").get_data(as_text=True)
    assert "{{7*7}}" in body
    assert "test-only-secret" not in body


def test_plain_text_content_still_renders(as_user):
    post(as_user("sara"), "/manage/announcement", {"title": "Hello", "body": "Plain text"})
    body = as_user("maya").get("/dashboard").get_data(as_text=True)
    assert "Hello" in body and "Plain text" in body
