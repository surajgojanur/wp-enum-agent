"""User merge semantics, confidence, and Report bookkeeping."""

from __future__ import annotations

from wp_enum_agent.models import BruteforceResult, Confidence, Report, User


def test_confidence_formats_as_word():
    assert str(Confidence.HIGH) == "high"
    assert f"{Confidence.LOW}" == "low"  # __format__ override


def test_merge_takes_max_confidence_and_unions():
    r = Report(target="http://x")
    r.add_user(User("admin", confidence=Confidence.MEDIUM, sources=["rest_api"], roles=[]))
    r.add_user(
        User("Admin", confidence=Confidence.HIGH, sources=["login_oracle"])
    )  # case-insensitive
    assert len(r.users) == 1
    u = r.users[0]
    assert u.confidence == Confidence.HIGH
    assert set(u.sources) == {"rest_api", "login_oracle"}


def test_admin_user_by_role_then_id():
    r = Report(target="http://x")
    r.add_user(User("bob", user_id=5, roles=["editor"]))
    r.add_user(User("root", user_id=1))
    assert r.admin_user().username == "root"  # id==1 fallback
    r.add_user(User("theboss", roles=["administrator"]))
    assert r.admin_user().username == "theboss"  # role wins


def test_has_user_and_find():
    r = Report(target="http://x")
    r.add_user(User("jane"))
    assert r.has_user("JANE") is True
    assert r.has_user("nope") is False
    assert r.find_user("jane").username == "jane"


def test_bruteforce_password_redaction():
    bad = BruteforceResult(attempted=True, username="admin", found=False, password="leak?")
    assert bad.to_dict()["password"] is None
    good = BruteforceResult(attempted=True, username="admin", found=True, password="admin123")
    assert good.to_dict()["password"] == "admin123"


def test_report_to_dict_shape():
    r = Report(target="http://x")
    r.is_wordpress = True
    r.add_user(User("admin", confidence=Confidence.HIGH))
    d = r.to_dict()
    assert d["target"] == "http://x"
    assert d["users"][0]["confidence"] == "high"
    assert "rest_state" in d and "wp_version" in d
