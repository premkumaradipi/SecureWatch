import pytest
from fastapi.testclient import TestClient

from app.database import Base, engine, SessionLocal
from app.main import app
from app.models.user import User


@pytest.fixture(autouse=True)
def reset_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


client = TestClient(app)


def test_register_login_and_me():
    registered = client.post("/api/auth/register", json={
        "name": "SOC Analyst", "email": "analyst@example.com", "password": "StrongPass123"
    })
    assert registered.status_code == 201
    login = client.post("/api/auth/login", json={
        "email": "analyst@example.com", "password": "StrongPass123"
    })
    assert login.status_code == 200
    token = login.json()["access_token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "analyst@example.com"


def test_invalid_login():
    response = client.post("/api/auth/login", json={
        "email": "missing@example.com", "password": "WrongPassword"
    })
    assert response.status_code == 401


def test_private_endpoint_requires_token():
    response = client.get("/api/dashboard/summary")
    assert response.status_code == 401


def test_private_endpoint_rejects_malformed_token():
    response = client.get(
        "/api/dashboard/summary",
        headers={"Authorization": "Bearer not-a-valid-token"},
    )
    assert response.status_code == 401


def test_password_change_requires_current_password():
    client.post("/api/auth/register", json={
        "name": "SOC Analyst", "email": "analyst@example.com", "password": "StrongPass123"
    })
    login = client.post("/api/auth/login", json={
        "email": "analyst@example.com", "password": "StrongPass123"
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    wrong = client.patch("/api/auth/password", headers=headers, json={
        "current_password": "incorrect",
        "new_password": "AnotherPass456",
    })
    assert wrong.status_code == 400

    changed = client.patch("/api/auth/password", headers=headers, json={
        "current_password": "StrongPass123",
        "new_password": "AnotherPass456",
    })
    assert changed.status_code == 200
    assert client.post("/api/auth/login", json={
        "email": "analyst@example.com", "password": "AnotherPass456"
    }).status_code == 200