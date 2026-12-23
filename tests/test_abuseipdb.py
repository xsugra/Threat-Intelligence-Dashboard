import pytest
import requests

from tid import abuseipdb
from tid.abuseipdb import AbuseIPDB
from tid.store import Store


class Reply:
    def __init__(self, status=200, data=None, headers=None):
        self.status_code, self._data, self.headers = status, data, headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)

    def json(self):
        return self._data


@pytest.fixture
def client(monkeypatch):
    calls = []
    client = AbuseIPDB(Store(":memory:"), "key")

    def get(url, params, **kwargs):
        calls.append(params["ipAddress"])
        if isinstance(client.reply, Exception):
            raise client.reply
        return client.reply
    monkeypatch.setattr(abuseipdb.requests, "get", get)
    client.calls = calls
    return client


@pytest.mark.parametrize("reply, message", [
    (Reply(401), "rejected"), (Reply(429, headers={"Retry-After": "9000"}), "limit"),
    (Reply(500), "did not answer"), (requests.Timeout(), "did not answer"),
    (Reply(200, {"errors": []}), "did not answer"),
])
def test_failure_is_never_stored_as_a_score(client, reply, message):
    client.reply = reply
    assert client.refresh("8.8.8.8") is False
    assert client.cached("8.8.8.8") is None
    assert message in client.error and client.status()["state"] == "error"
    client.refresh("1.1.1.1")
    assert client.calls == ["8.8.8.8"], "lookups pause after a failure"


def test_answers_are_cached(client):
    client.reply = Reply(200, {"data": {"abuseConfidenceScore": 90, "totalReports": 4}})
    assert client.refresh("8.8.8.8") and client.refresh("8.8.8.8")
    assert client.calls == ["8.8.8.8"]
    assert client.cached("8.8.8.8")["score"] == 90


@pytest.mark.parametrize("key", [None, "", "your_abuseipdb_api_key_here", "TVOJ_API_KLUC_SEM"])
def test_placeholder_keys_turn_it_off(key):
    client = AbuseIPDB(Store(":memory:"), key)
    assert client.status()["state"] == "off" and not client.refresh("8.8.8.8")
