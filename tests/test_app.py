from fastapi.testclient import TestClient
from app.main import app
client = TestClient(app)

def test_workflow_review():
    wf = "name: CI\non: [pull_request_target]\nsteps:\n  - uses: actions/checkout@main\n"
    r = client.post("/api/review", json={"workflow_yaml": wf}).json()
    rules = {f["rule"] for f in r["findings"]}
    assert {"PG-001", "PG-003", "PG-004"}.issubset(rules)
