import os
from conftest import post, make_file


def _new(c, f):
    return post(c, "/manage/new", {"title": "U", "category": "Web", "description": "d", "points": "5",
                                   "flag": "flag{u}", "hint": "h", "file": f}, content_type="multipart/form-data")


def test_dangerous_extensions_are_rejected(flask_app, as_user):
    c = as_user("sara")
    for name in ("evil.html", "evil.svg", "evil.py", "evil.php", "noextension"):
        _new(c, make_file(name, b"<script>alert(1)</script>"))
    assert os.listdir(flask_app.config["UPLOAD_FOLDER"]) == []


def test_upload_cannot_overwrite_existing_file(flask_app, as_user):
    target = os.path.join(flask_app.config["UPLOAD_FOLDER"], "evidence_readme.txt")
    with open(target, "wb") as fh:
        fh.write(b"ORIGINAL")
    _new(as_user("sara"), make_file("evidence_readme.txt", b"OVERWRITTEN"))
    assert open(target, "rb").read() == b"ORIGINAL"


def test_oversized_upload_is_rejected(flask_app, as_user):
    r = _new(as_user("sara"), make_file("big.zip", b"0" * (12 * 1024 * 1024)))
    assert r.status_code == 413


def test_allowed_file_type_is_accepted(flask_app, as_user):
    r = _new(as_user("sara"), make_file("notes.txt", b"ok"))
    assert r.status_code == 302 and len(os.listdir(flask_app.config["UPLOAD_FOLDER"])) == 1
