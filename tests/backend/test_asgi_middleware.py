def test_asgi_body_size_header_limit_rejected(client):
    # Send a request with a Content-Length header declaring > 26 MB (e.g. 30 MB)
    headers = {
        "Content-Length": str(30 * 1024 * 1024),
        "Content-Type": "application/json",
    }
    response = client.post("/", headers=headers, content=b"")
    assert response.status_code == 413
    data = response.json()
    assert data["code"] == "PAYLOAD_TOO_LARGE"
    assert "exceeds maximum allowed size" in data["detail"]


def test_asgi_body_size_allowed_under_limit(client):
    # Request within size limits
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
