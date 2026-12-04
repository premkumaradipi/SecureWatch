from fastapi.testclient import TestClient

from app.main import app


def test_vite_fallback_port_is_allowed_by_cors():
    origin = "http://localhost:5174"
    with TestClient(app) as client:
        response = client.options(
            "/api/auth/register",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin


def test_untrusted_origin_is_not_allowed_by_cors():
    with TestClient(app) as client:
        response = client.options(
            "/api/auth/register",
            headers={
                "Origin": "https://untrusted.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers
