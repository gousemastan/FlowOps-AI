import os
from pathlib import Path

os.environ["DATABASE_URL"] = "sqlite:///./test_flowops.db"
os.environ["SECRET_KEY"] = "test-secret-for-automated-tests"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@example.com"
os.environ["ENVIRONMENT"] = "test"

from fastapi.testclient import TestClient
from app.main import app, Base, engine

Base.metadata.drop_all(engine)
Base.metadata.create_all(engine)
client = TestClient(app)


def register(name, email):
    return client.post(
        "/api/v1/auth/register",
        json={"name": name, "email": email, "password": "password123"},
    )


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_register_login_and_task():
    response = register("Test Admin", "admin@example.com")
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    assert response.json()["user"]["role"] == "admin"

    me = client.get("/api/v1/users/me", headers=auth(token))
    assert me.status_code == 200
    assert me.json()["role"] == "admin"

    task = client.post(
        "/api/v1/tasks",
        headers=auth(token),
        json={"title": "Prepare onboarding", "description": "Check forms",
              "department": "HR", "priority": "high"},
    )
    assert task.status_code == 200
    assert client.get("/api/v1/tasks", headers=auth(token)).json()[0]["title"] == "Prepare onboarding"


def test_login_rejects_wrong_password():
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "wrongpass"},
    )
    assert response.status_code == 401


def test_employee_data_isolation_and_approval_status():
    admin_response = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "password123"},
    )
    admin_token = admin_response.json()["access_token"]

    employee_response = register("Employee Two", "employee@example.com")
    assert employee_response.status_code == 200
    employee_token = employee_response.json()["access_token"]
    assert employee_response.json()["user"]["role"] == "employee"

    employee_task = client.post(
        "/api/v1/agents/run",
        headers=auth(employee_token),
        json={"title": "HR onboarding", "department": "HR", "priority": "normal"},
    )
    assert employee_task.status_code == 200
    assert employee_task.json()["task"]["status"] == "awaiting_approval"

    employee_approvals = client.get("/api/v1/approvals", headers=auth(employee_token))
    assert employee_approvals.status_code == 200
    assert len(employee_approvals.json()) == 1

    employee_tasks = client.get("/api/v1/tasks", headers=auth(employee_token)).json()
    assert all(task["created_by"] == employee_response.json()["user"]["id"] for task in employee_tasks)

    admin_tasks = client.get("/api/v1/tasks", headers=auth(admin_token)).json()
    assert len(admin_tasks) >= len(employee_tasks)

    second_response = register("Second Employee", "second@example.com")
    second_token = second_response.json()["access_token"]
    assert client.get("/api/v1/tasks", headers=auth(second_token)).json() == []
    assert client.get("/api/v1/approvals", headers=auth(second_token)).json() == []

    upload_response = client.post(
        "/api/v1/documents/upload",
        headers=auth(employee_token),
        files={"file": ("private.txt", b"Confidential onboarding notes", "text/plain")},
    )
    assert upload_response.status_code == 200, upload_response.text
    assert len(client.get("/api/v1/documents", headers=auth(employee_token)).json()) == 1
    assert client.get("/api/v1/documents", headers=auth(second_token)).json() == []


def test_employee_cannot_access_admin_routes():
    employee_response = client.post(
        "/api/v1/auth/login",
        json={"email": "employee@example.com", "password": "password123"},
    )
    employee_token = employee_response.json()["access_token"]
    assert client.get("/api/v1/admin/users", headers=auth(employee_token)).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=auth(employee_token)).status_code == 403


def test_malformed_token_returns_401():
    response = client.get(
        "/api/v1/users/me",
        headers={"Authorization": "Bearer not-a-valid-signed-token"},
    )
    assert response.status_code == 401


def test_openapi_schema_is_available():
    response = client.get("/openapi.json")
    assert response.status_code == 200
    assert "/api/v1/agents/run" in response.json()["paths"]
