"""AbuseIPDB lookups. Optional: this is the only source that is sent observed addresses."""

import logging
import time
from email.utils import parsedate_to_datetime

import requests

from tid.feeds import USER_AGENT
from tid.store import Store

log = logging.getLogger(__name__)

URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_FOR = 86400
PLACEHOLDERS = {"", "your_abuseipdb_api_key_here", "your_actual_api_key_here", "TVOJ_API_KLUC_SEM"}


def _retry_after(value: str | None) -> float:
    """Seconds to wait, from either form of the Retry-After header."""
    try:
        return max(60.0, float(value or 3600))
    except ValueError:
        try:
            return max(60.0, parsedate_to_datetime(value).timestamp() - time.time())
        except (TypeError, ValueError):
            return 3600.0


class AbuseIPDB:
    def __init__(self, store: Store, key: str | None):
        self._store = store
        self._key = (key or "").strip()
        self.enabled = self._key not in PLACEHOLDERS
        self.error = ""
        self._paused_until = 0.0

    def cached(self, ip: str) -> dict | None:
        """The last answer, however old; callers show its age."""
        return self._store.get_reputation(ip) if self.enabled else None

    def refresh(self, ip: str) -> bool:
        """Look up the address if the cached answer is old. False when lookups are paused."""
        if not self.enabled:
            return False
        cached = self._store.get_reputation(ip)
        if cached and time.time() - cached["checked"] < CACHE_FOR:
            return True
        if time.time() < self._paused_until:
            return False
        try:
            response = requests.get(
                URL, params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=10,
                headers={"Accept": "application/json", "Key": self._key, "User-Agent": USER_AGENT})
            if response.status_code == 429:
                return self._pause("The daily AbuseIPDB limit is used up.",
                                   _retry_after(response.headers.get("Retry-After")))
            if response.status_code in (401, 403):
                return self._pause("AbuseIPDB rejected the API key. Check it and restart.", 3600)
            response.raise_for_status()
            data = response.json()["data"]
            self._store.set_reputation(ip, {
                "score": int(data["abuseConfidenceScore"]),
                "reports": int(data.get("totalReports") or 0),
                "usage": data.get("usageType") or "",
                "domain": data.get("domain") or "",
                "allowlisted": bool(data.get("isWhitelisted")),
            })
        except (requests.RequestException, KeyError, TypeError, ValueError) as error:
            log.warning("AbuseIPDB lookup failed: %s", error)
            return self._pause("AbuseIPDB did not answer. Trying again in 5 minutes.", 300)
        self.error = ""
        return True

    def _pause(self, message: str, seconds: float) -> bool:
        self.error = message
        self._paused_until = time.time() + seconds
        return False

    def status(self) -> dict:
        state = "off" if not self.enabled else "error" if self.error else "ready"
        return {"state": state, "error": self.error}
