import pytest
from httpx import AsyncClient
from main import app

@pytest.mark.anyio
async def test_register_success():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        r = await ac.post("/auth/register", json={
            "username": "user1",
            "password": "pass1"
        })
        assert r.status_code == 201
        assert r.json()["username"] == "user1"


@pytest.mark.anyio
async def test_register_duplicate():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        await ac.post("/auth/register", json={"username": "user2", "password": "pass2"})
        r = await ac.post("/auth/register", json={"username": "user2", "password": "pass2"})
        assert r.status_code == 400


@pytest.mark.anyio
async def test_login_success():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        await ac.post("/auth/register", json={"username": "loginuser", "password": "123"})
        r = await ac.post("/auth/login", data={"username": "loginuser", "password": "123"})
        assert r.status_code == 200
        assert "access_token" in r.json()


@pytest.mark.anyio
async def test_login_fail():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        r = await ac.post("/auth/login", data={"username": "nouser", "password": "nopass"})
        assert r.status_code == 401


@pytest.mark.anyio
async def test_me_authorized():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        await ac.post("/auth/register", json={"username": "meuser", "password": "123"})
        t = await ac.post("/auth/login", data={"username": "meuser", "password": "123"})
        token = t.json()["access_token"]

        r = await ac.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.json()["username"] == "meuser"


@pytest.mark.anyio
async def test_me_unauthorized():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        r = await ac.get("/auth/me")
        assert r.status_code == 401


@pytest.mark.anyio
async def test_refresh_success():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        await ac.post("/auth/register", json={"username": "refuser", "password": "111"})
        t = await ac.post("/auth/login", data={"username": "refuser", "password": "111"})
        token = t.json()["refresh_token"]

        r = await ac.post("/auth/refresh", json={"refresh_token": token})
        assert r.status_code == 200
        assert "access_token" in r.json()


@pytest.mark.anyio
async def test_refresh_fail():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        r = await ac.post("/auth/refresh", json={"refresh_token": "badtoken"})
        assert r.status_code == 401


@pytest.mark.anyio
async def test_logout_success():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        await ac.post("/auth/register", json={"username": "logoutuser", "password": "999"})
        t = await ac.post("/auth/login", data={"username": "logoutuser", "password": "999"})
        token = t.json()["access_token"]

        r = await ac.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.json()["msg"] == "logged out"


@pytest.mark.anyio
async def test_logout_unauthorized():
    async with AsyncClient(app=app, base_url="http://test") as ac:
        r = await ac.post("/auth/logout")
        assert r.status_code == 401
