from conftest import login_as


def test_admin_can_open_manage(client):
    login_as(client, "admin")
    assert client.get("/manage").status_code == 200


def test_player_cannot_open_manage(client):
    login_as(client, "maya")
    assert client.get("/manage").status_code == 403