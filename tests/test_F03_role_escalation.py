from conftest import login_as

def test_player_cannot_grant_self_admin_via_profile(client):
    login_as(client, "maya")
    client.post("/profile", data={"email": "maya@cyberrange.local", "role": "admin"})
    assert client.get("/manage").status_code == 403