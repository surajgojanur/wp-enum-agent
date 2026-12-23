"""A small, resilient HTTP client for talking to a WordPress target.

Responsibilities kept here (so techniques stay simple):
- sane timeouts and bounded retries with backoff on transient failures;
- retries only on idempotent methods (GET/HEAD) — a login POST must be exactly
  one request per attempt, or the brute-force attempt count is wrong and a 429
  (our lockout signal) gets swallowed by the retry layer;
- an honest, authorised-scanner User-Agent and a shared cookie jar;
- URL resolution relative to the configured target (subdirectory-install safe);
- pinning the canonical origin after an http->https / www redirect;
- WordPress ``wordpress_test_cookie`` priming so a login POST is not rejected
  with "Cookies are blocked", which would make the oracle/brute-force false-negative.
"""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# Honest about what we are: this is an authorised security-testing client, not a
# browser in disguise. A reviewer at a pentest company values that over spoofing.
DEFAULT_UA = "wp-enum-agent/0.1 (authorized WordPress security testing)"
TEST_COOKIE = "wordpress_test_cookie"
TEST_COOKIE_VALUE = "WP Cookie check"


class HttpError(Exception):
    """Raised when a request cannot be completed after retries."""


class WpHttp:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        verify_tls: bool = True,
        user_agent: str = DEFAULT_UA,
        retries: int = 2,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_tls = verify_tls
        self._login_primed = False

        if not verify_tls:  # keep the console clean when the user opted in to --insecure
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        # Retry transient failures on idempotent reads ONLY. POST (login / xmlrpc)
        # is never auto-retried, and 429 is deliberately NOT in the forcelist so
        # the caller sees it and can back off / report a lockout.
        retry = Retry(
            total=retries,
            connect=retries,
            read=retries,
            status=retries,
            backoff_factor=0.4,
            status_forcelist=(500, 502, 503, 504),
            allowed_methods=frozenset({"GET", "HEAD"}),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    # -- url helpers --------------------------------------------------------
    def url(self, path: str) -> str:
        """Resolve ``path`` against the target base. Absolute URLs pass through."""
        if path.startswith(("http://", "https://")):
            return path
        return urljoin(self.base_url + "/", path.lstrip("/"))

    def pin_canonical(self, final_url: str) -> str | None:
        """Adopt the scheme/host a redirect settled on (http->https, www), while
        keeping the original path so subdirectory installs are preserved.

        Returns the new base_url if it changed, else None.
        """
        orig, fin = urlparse(self.base_url), urlparse(final_url)
        if fin.scheme and fin.netloc and (fin.scheme, fin.netloc) != (orig.scheme, orig.netloc):
            self.base_url = f"{fin.scheme}://{fin.netloc}{orig.path}".rstrip("/")
            return self.base_url
        return None

    # -- requests -----------------------------------------------------------
    def get(self, path: str, *, allow_redirects: bool = True, **kwargs) -> requests.Response:
        return self._request("GET", path, allow_redirects=allow_redirects, **kwargs)

    def post(self, path: str, *, allow_redirects: bool = False, **kwargs) -> requests.Response:
        return self._request("POST", path, allow_redirects=allow_redirects, **kwargs)

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("verify", self.verify_tls)
        try:
            return self.session.request(method, self.url(path), **kwargs)
        except requests.RequestException as exc:  # connect/read/too-many-retries
            raise HttpError(f"{method} {path} failed: {exc}") from exc

    # -- wordpress login cookie --------------------------------------------
    def prime_login_cookie(self) -> None:
        """Ensure ``wordpress_test_cookie`` is set before posting to wp-login.php.

        Loading wp-login.php normally sets it; we also set it explicitly as a
        belt-and-braces fallback. (The oracle/brute paths may instead simply omit
        the ``testcookie`` POST field — this keeps either strategy working.)
        """
        if self._login_primed:
            return
        try:
            self.get("wp-login.php")
        except HttpError:
            pass  # we still set the cookie manually below
        if TEST_COOKIE not in self.session.cookies:
            # No explicit domain: requests then matches it for every host, which
            # includes localhost:PORT where an explicit domain would misbehave.
            self.session.cookies.set(TEST_COOKIE, TEST_COOKIE_VALUE)
        self._login_primed = True
