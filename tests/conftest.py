import pytest

from tid.collector import Flow, Snapshot
from tid.service import Service


def flow(ip="8.8.8.8", port=443, process="curl", direction="out", exe=None, **extra):
    return Flow(ip, port, "tcp", direction, process, exe or f"/usr/bin/{process}", "sam", 42, 50000,
                "ESTABLISHED", **extra)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to use the network")
    monkeypatch.setattr("requests.sessions.Session.request", refuse)


@pytest.fixture
def flows():
    return []


@pytest.fixture
def service(tmp_path, flows):
    service = Service(tmp_path, None, lambda: Snapshot(list(flows)))
    yield service
    service.store.close()


def load(service, feed_id, *entries):
    from tid.feeds import Index
    service.feeds._indexes[feed_id] = Index(entries)
