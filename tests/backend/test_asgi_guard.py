"""Unit tests for ASGI request-body size guard."""

import pytest
from fastapi import FastAPI, Request, UploadFile, File
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.safeguards import RequestSizeLimitMiddleware


def test_asgi_guard_content_length_header_too_large(client):
    # Set Content-Length header exceeding max_request_body_bytes
    oversized_length = settings.max_request_body_bytes + 1024
    headers = {"Content-Length": str(oversized_length)}

    response = client.post("/api/v1/health", headers=headers)
    assert response.status_code == 413
    data = response.json()
    assert "Request body exceeds maximum allowed size" in data["detail"]


def test_asgi_guard_content_length_within_limit(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_asgi_guard_streamed_chunks_too_large():
    # Create an app instance with a tight limit (1 KB) to test streaming chunk rejection
    test_app = FastAPI()
    test_app.add_middleware(RequestSizeLimitMiddleware, max_body_bytes=1024)

    @test_app.post("/test-stream")
    async def upload_endpoint(request: Request):
        # Reading body invokes ASGI receive() stream
        body = await request.body()
        return {"size": len(body)}

    test_client = TestClient(test_app)

    # Generator providing chunks that exceed 1024 bytes (5 * 512 = 2560 bytes)
    def chunk_generator():
        for _ in range(5):
            yield b"X" * 512

    # In httpx/TestClient, content=generator streams without Content-Length
    response = test_client.post("/test-stream", content=chunk_generator())
    assert response.status_code == 413
    assert "Streamed request body exceeds maximum allowed size" in response.json()["detail"]


def test_asgi_guard_streamed_multipart_too_large():
    # Test that multipart file uploads exceeding limit are caught during streaming before spooling
    test_app = FastAPI()
    test_app.add_middleware(RequestSizeLimitMiddleware, max_body_bytes=2048)

    @test_app.post("/test-upload")
    async def upload_file_endpoint(file: UploadFile = File(...)):
        content = await file.read()
        return {"filename": file.filename, "size": len(content)}

    test_client = TestClient(test_app)

    # File size 5000 bytes > 2048 limit
    files = {"file": ("big.log", b"A" * 5000, "text/plain")}
    response = test_client.post("/test-upload", files=files)
    assert response.status_code == 413
    assert "exceeds maximum allowed size" in response.json()["detail"]


def test_asgi_guard_multipart_boundary_within_limit(client):
    # Sending a legitimate small multipart file should succeed through ASGI guard
    files = {"file": ("test.log", b"Nov 27 12:00:00 sshd: Accepted password", "text/plain")}
    response = client.post("/api/v1/health", files=files)
    # The health endpoint is GET only, so method not allowed (405) means it passed through the size guard!
    assert response.status_code == 405
