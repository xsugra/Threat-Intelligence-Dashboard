import pytest
from conftest import flow

from tid.cli import main
from tid.demo import DemoService
from tid.web import create_app

HEADERS = {"X-TID": "1"}


@pytest.fixture
def client(service, flows):
    flows.append(flow())
    service.scan()
    return create_app(service).test_client()


def test_state_and_page(client):
    assert client.get("/").status_code == 200
    reply = client.get("/api/state")
    assert reply.json["endpoints"][0]["ip"] == "8.8.8.8"
    assert "default-src 'none'" in reply.headers["Content-Security-Policy"]


@pytest.mark.parametrize("path", ["/", "/api/state", "/api/export/csv", "/static/app.js"])
def test_dns_rebinding_is_refused(client, path):
    assert client.get(path, base_url="http://attacker.example").status_code == 400


@pytest.mark.parametrize("path", ["/api/scan", "/api/check", "/api/update/feeds",
                                  "/api/endpoints/8.8.8.8/decision"])
def test_cross_site_posts_are_refused(client, path):
    assert client.post(path, json={}).status_code == 403


def test_decision(client):
    path = "/api/endpoints/8.8.8.8/decision"
    reply = client.post(path, json={"state": "expected", "note": "dns"}, headers=HEADERS)
    assert reply.json["endpoints"][0]["decision"]["note"] == "dns"
    reply = client.post(path, json={"state": None}, headers=HEADERS)
    assert reply.json["endpoints"][0]["decision"] is None
    assert client.post(path, json={"state": "x"}, headers=HEADERS).status_code == 400
    assert client.post(path, json={"note": 3}, headers=HEADERS).status_code == 400
    assert client.post("/api/endpoints/9.9.9.9/decision", json={"state": "expected"},
                       headers=HEADERS).status_code == 404


def test_check_and_export(client):
    assert client.post("/api/check", json=["x"], headers=HEADERS).status_code == 400
    reply = client.post("/api/check", json={"text": "8.8.8.8"}, headers=HEADERS)
    assert reply.json["results"][0]["seen"] is True
    for kind in ("csv", "json", "stix"):
        assert client.get(f"/api/export/{kind}").status_code == 200
    assert client.get("/api/export/exe").status_code == 404


def test_demo_covers_every_bay():
    service = DemoService()
    assert {row["bay"] for row in service.endpoints()} == {"decide", "working", "quiet"}
    reply = create_app(service).test_client().post("/api/update/geo", headers=HEADERS)
    assert reply.status_code == 409


def test_cli_exit_code_signals_hostile(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TID_DATA", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "feeds").mkdir()
    (tmp_path / "feeds" / "c2intel.feed").write_text("1.1.1.1,Possible Cobaltstrike C2 IP\n")
    assert main(["check", "1.1.1.1"]) == 2
    assert "Cobaltstrike" in capsys.readouterr().out
    assert main(["check", "8.8.8.8"]) == 0
    assert "Only 1 of 6" in capsys.readouterr().err
