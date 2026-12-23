import os
import time

import pytest
import requests

from tid import feeds
from tid.addresses import parse
from tid.feeds import FEEDS, FeedSet, Index

BODIES = {
    "feodo": '[{"ip_address": "1.1.1.1", "port": 443, "malware": "QakBot"}]',
    "c2intel": "#ip,ioc\n1.1.1.2,Possible Cobaltstrike C2 IP\n",
    "drop4": '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata"}\n',
    "drop6": '{"cidr":"2606:4700::/32","sblid":"SBL1","rir":"arin"}\n',
    "tor": "1.1.1.3\n1.1.1.4\n",
    "ipsum": "# comment\n1.1.1.5\t9\n",
}


@pytest.fixture
def serve(monkeypatch):
    bodies = {feed.url: BODIES[feed.id] for feed in FEEDS}

    def download(url):
        body = bodies[url]
        if isinstance(body, Exception):
            raise body
        return body.encode()
    monkeypatch.setattr(feeds, "download", download)
    return lambda feed_id, body: bodies.update(
        {feed.url: body for feed in FEEDS if feed.id == feed_id})


@pytest.mark.parametrize("ip, expected", [
    ("1.1.1.1", {"feodo": "QakBot"}), ("1.1.1.2", {"c2intel": "Cobaltstrike"}),
    ("1.10.31.255", {"drop4": "SBL256894"}), ("1.10.32.0", {}),
    ("2606:4700::1111", {"drop6": "SBL1"}), ("1.1.1.4", {"tor": ""}), ("1.1.1.5", {"ipsum": "9"}),
])
def test_every_format_is_read_and_survives_a_restart(tmp_path, serve, ip, expected):
    FeedSet(tmp_path).update()
    assert FeedSet(tmp_path).match(parse(ip)) == expected


@pytest.mark.parametrize("broken", [
    requests.ConnectionError(), "<html>Maintenance</html>", "", "#\n"])
def test_failed_update_keeps_the_old_copy_and_says_so(tmp_path, serve, broken):
    feed_set = FeedSet(tmp_path)
    feed_set.update()
    serve("ipsum", broken)
    feed_set.update()
    assert feed_set.match(parse("1.1.1.5")) == {"ipsum": "9"}
    row = next(row for row in feed_set.status() if row["id"] == "ipsum")
    assert row["error"] and row["state"] == "ready"


def test_feodo_may_be_empty_but_not_garbage(tmp_path, serve):
    serve("feodo", "[]")
    feed_set = FeedSet(tmp_path)
    feed_set.update()
    assert "feodo" in feed_set.ready
    serve("feodo", "<html>")
    other = FeedSet(tmp_path / "other")
    other.update()
    assert "feodo" not in other.ready


def test_old_feeds_are_marked_stale(tmp_path, serve):
    FeedSet(tmp_path).update()
    old = time.time() - 5 * 86400
    os.utime(tmp_path / "tor.feed", (old, old))
    feed_set = FeedSet(tmp_path)
    assert {row["id"]: row["state"] for row in feed_set.status()}["tor"] == "stale"
    assert feed_set.due(12 * 3600)


def test_index_prefers_the_most_specific_network():
    index = Index([("1.0.0.0/8", "wide"), ("1.2.3.4", "host")])
    assert index.get(parse("1.2.3.4")) == "host"
    assert index.get(parse("1.2.3.5")) == "wide"
    assert index.get(parse("2.0.0.0")) is None
