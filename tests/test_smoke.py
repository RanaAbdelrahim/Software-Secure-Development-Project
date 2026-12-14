def test_login_page_loads(client):
    assert client.get('/login').status_code == 200
