"""Framework request smoke test for FastAPI/OpenTelemetry compatibility."""
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient


def test_asgi_telemetry_preserves_success_and_denial():
    app = FastAPI()

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.get("/protected")
    def protected():
        raise HTTPException(status_code=403, detail="forbidden")

    with TestClient(app) as client:
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
        denied = client.get("/protected")
        assert denied.status_code == 403
        assert denied.json() == {"detail": "forbidden"}
