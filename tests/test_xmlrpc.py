"""XML-RPC status probing and multicall brute-force parsing.

Includes the regression for the false-positive a reviewer found: a response that is
NOT a real multicall success (e.g. a listMethods array) must never be read as a crack.
"""

from __future__ import annotations

import responses
from conftest import BASE

from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.models import Report
from wp_enum_agent.techniques.base import TechniqueContext
from wp_enum_agent.techniques.xmlrpc import XmlrpcTechnique, multicall_login, xmlrpc_status

_LISTMETHODS = (
    "<?xml version='1.0'?><methodResponse><params><param><value><array><data>"
    "<value><string>system.multicall</string></value>"
    "<value><string>wp.getUsersBlogs</string></value>"
    "</data></array></value></param></params></methodResponse>"
)

_FAULT = "<value><struct><member><name>faultCode</name><value><int>403</int></value></member></struct></value>"
_SUCCESS = "<value><array><data><value><string>blog</string></value></data></array></value>"


def _multicall_body(entries):
    inner = "".join(entries)
    return (
        "<?xml version='1.0'?><methodResponse><params><param><value><array><data>"
        f"{inner}</data></array></value></param></params></methodResponse>"
    )


def _http():
    return WpHttp(BASE, timeout=2.0)


@responses.activate
def test_status_detects_enabled_and_multicall():
    responses.add(responses.POST, f"{BASE}/xmlrpc.php", body=_LISTMETHODS, status=200)
    enabled, methods = xmlrpc_status(_http())
    assert enabled is True
    assert "system.multicall" in methods


@responses.activate
def test_multicall_miss_on_all_faults():
    responses.add(responses.POST, f"{BASE}/xmlrpc.php", body=_multicall_body([_FAULT]), status=200)
    pw, attempts = multicall_login(_http(), "admin", ["wrong1", "wrong2"])
    assert pw is None
    assert attempts == 2  # the amplification count (two creds in one request)


@responses.activate
def test_multicall_hit_returns_password_at_success_index():
    # First cred faults, second succeeds (a real getUsersBlogs array payload).
    responses.add(
        responses.POST, f"{BASE}/xmlrpc.php", body=_multicall_body([_FAULT, _SUCCESS]), status=200
    )
    pw, _ = multicall_login(_http(), "admin", ["wrong", "correct-horse"])
    assert pw == "correct-horse"


@responses.activate
def test_listmethods_body_is_not_misread_as_crack():
    # Regression: a non-multicall response (string array) must NOT count as success.
    responses.add(responses.POST, f"{BASE}/xmlrpc.php", body=_LISTMETHODS, status=200)
    pw, _ = multicall_login(_http(), "admin", ["anything", "else"])
    assert pw is None


@responses.activate
def test_technique_records_report_flags():
    responses.add(responses.POST, f"{BASE}/xmlrpc.php", body=_LISTMETHODS, status=200)
    report = Report(target=BASE)
    XmlrpcTechnique().run(TechniqueContext(http=_http(), report=report))
    assert report.xmlrpc_enabled is True
    assert report.xmlrpc_multicall is True
