import os
from conftest import post, make_file


def _plant_secret(flask_app):
    secret = os.path.join(os.path.dirname(flask_app.config["UPLOAD_FOLDER"]), "secret.txt")
    with open(secret, "w") as fh:
        fh.write("TOP-SECRET-OUTSIDE-UPLOADS")
    return secret


def test_download_cannot_escape_upload_folder(flask_app, as_user):
    _plant_secret(flask_app)
    c = as_user("maya")
    for url in ("/challenge-file/../secret.txt", "/challenge-file/%2e%2e/secret.txt",
                "/challenge-file/..%2fsecret.txt"):
        r = c.get(url)
        assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.get_data(), url


def test_download_absolute_path_is_rejected(flask_app, as_user):
    secret = _plant_secret(flask_app)
    c = as_user("maya")
    r = c.get("/challenge-file/" + secret.lstrip("/"), follow_redirects=True)
    r2 = c.get("/challenge-file//" + secret.lstrip("/"), follow_redirects=True)
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r.get_data()
    assert b"TOP-SECRET-OUTSIDE-UPLOADS" not in r2.get_data()


def test_upload_filename_cannot_write_outside_upload_folder(flask_app, as_user):
    c = as_user("sara")
    outside = os.path.join(os.path.dirname(flask_app.config["UPLOAD_FOLDER"]), "pwned.txt")
    post(c, "/manage/new", {"title": "t", "category": "Web", "description": "d", "points": "10",
                            "flag": "flag{x}", "hint": "h", "file": make_file("../pwned.txt", b"owned")},
         content_type="multipart/form-data")
    assert not os.path.exists(outside)


def test_legitimate_challenge_file_download_works(flask_app, as_user):
    sara = as_user("sara")
    post(sara, "/manage/new", {"title": "Dl", "category": "Forensics", "description": "d", "points": "10",
                               "flag": "flag{dl}", "hint": "h", "file": make_file("evidence.txt", b"hello-bytes")},
         content_type="multipart/form-data")
    import sqlite3
    row = sqlite3.connect(flask_app.config["DATABASE"]).execute(
        "SELECT file_name FROM challenges WHERE title='Dl'").fetchone()
    assert row and row[0]
    r = as_user("maya").get("/challenge-file/" + row[0])
    assert r.status_code == 200 and r.get_data() == b"hello-bytes"
