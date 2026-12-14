import io
import os

import pytest

import app as app_module

DEMO = {
    "admin": "AdminPass!2026",
    "maya": "MayaPass!2026",
    "omar": "OmarPass!2026",
    "sara": "SaraPass!2026",
}


@pytest.fixture
def flask_app(tmp_path):
    a = app_module.app
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    a.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
        UPLOAD_FOLDER=str(upload_dir),
    )
    if hasattr(app_module, "reset_rate_limits"):
        app_module.reset_rate_limits()
    return a


@pytest.fixture
def client(flask_app):
    return flask_app.test_client()


def csrf_token(client):
    with client.session_transaction() as sess:
        sess.setdefault("csrf_token", "test-csrf-token")
        return sess["csrf_token"]


def post(client, url, data=None, **kwargs):
    data = dict(data or {})
    data.setdefault("csrf_token", csrf_token(client))
    return client.post(url, data=data, **kwargs)


def login(client, username):
    return post(client, "/login", {"identity": username, "password": DEMO[username]})


@pytest.fixture
def as_user(flask_app):
    def make(username):
        c = flask_app.test_client()
        login(c, username)
        return c
    return make


def make_file(name, content=b"data"):
    return (io.BytesIO(content), name)
