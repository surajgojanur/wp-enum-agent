"""The bundled detection rules."""

from __future__ import annotations

import re

from ..http_client import HttpError, WpHttp
from ..models import Report
from .base import Detection, Finding

_README_VERSION = re.compile(r"[Vv]ersion\s+(\d+\.\d+(?:\.\d+)?)")


class VersionDisclosure(Detection):
    name = "version_disclosure"

    def check(self, http: WpHttp, report: Report) -> Finding | None:
        # Already have a version from the generator tag?
        version = report.wp_version
        source = "generator meta tag / REST" if version else ""
        # /readme.html is the classic exact-version leak; one cheap GET.
        try:
            resp = http.get("readme.html")
            if resp.status_code == 200 and "wordpress" in (resp.text or "").lower():
                m = _README_VERSION.search(resp.text or "")
                if m:
                    version = f"WordPress {m.group(1)}"
                    source = "/readme.html"
        except HttpError:
            pass
        if not version:
            return None
        return Finding(
            rule=self.name,
            severity="low",
            title="WordPress version disclosed",
            detail=(
                f"Version is discoverable ({version}) via {source}. A precise version lets an "
                "attacker map known CVEs to the target. Remove readme.html and suppress the "
                "generator meta tag."
            ),
        )


class XmlrpcSurface(Detection):
    name = "xmlrpc_surface"

    def check(self, http: WpHttp, report: Report) -> Finding | None:
        if not report.xmlrpc_enabled:
            return None
        extra = (
            " system.multicall is available, which lets an attacker test many passwords per "
            "request (brute-force amplification) and enables pingback-based SSRF/DDoS."
            if report.xmlrpc_multicall
            else " pingback methods may enable SSRF/DDoS reflection."
        )
        return Finding(
            rule=self.name,
            severity="medium" if report.xmlrpc_multicall else "low",
            title="xmlrpc.php is enabled",
            detail="xmlrpc.php responds to method introspection."
            + extra
            + " Disable it or restrict access if the site does not need it.",
        )


class OpenUserEnumeration(Detection):
    name = "open_user_enumeration"

    def check(self, http: WpHttp, report: Report) -> Finding | None:
        vectors = []
        if report.rest_state == "open" and any("rest_api" in u.sources for u in report.users):
            vectors.append("the REST /wp/v2/users endpoint")
        if any("author_archive" in u.sources for u in report.users):
            vectors.append("author archives (/?author=N)")
        if any("oembed" in u.sources for u in report.users):
            vectors.append("the oEmbed endpoint")
        if not vectors:
            return None
        return Finding(
            rule=self.name,
            severity="medium",
            title="User enumeration is possible",
            detail=(
                "Valid usernames leak anonymously via "
                + ", ".join(vectors)
                + ". Combined with no login rate-limiting this is the precondition for the "
                "credential brute-force this tool demonstrates. Restrict the REST users route, "
                "disable author archives, and add login throttling."
            ),
        )


DEFAULT_DETECTIONS: list[Detection] = [
    VersionDisclosure(),
    XmlrpcSurface(),
    OpenUserEnumeration(),
]
