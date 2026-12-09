"""
Module status must say what can really run here: the static engine's libraries load,
pytsk3 loads (and why not), and a configured sandbox actually answers.

The sandbox is the stand-in from tests_phase3_dynamic.py, never a real CAPE.
"""
import importlib
import sys

import httpx
import pytest

from backend import analyzers, jobs, modules
from backend.analyzers.disk import DiskAnalyzer
from backend.analyzers.static import StaticAnalyzer
from tests_phase3_api import Api, reset_limits  # noqa: F401 - reset_limits is a fixture
from tests_phase3_core import PE_BYTES, platform  # noqa: F401 - platform is a fixture
from tests_phase3_dynamic import TOKEN, URL, cape, sandbox_on  # noqa: F401 - fixtures


@pytest.fixture(autouse=True)
def fresh_sandbox_status():
    modules.forget_sandbox_status()
    yield
    modules.forget_sandbox_status()


def connected():
    return modules.availability("dynamic", check_connection=True)


# --------------------------------------------------------------------- static

def test_static_is_available_when_its_libraries_load():
    assert StaticAnalyzer().availability() == (True, "")


@pytest.mark.parametrize("library", ["pefile", "elftools", "pypdf"])
def test_static_is_unavailable_without_a_parser_library(monkeypatch, library):
    monkeypatch.setitem(sys.modules, library, None)

    available, reason = StaticAnalyzer().availability()

    assert available is False and library in reason


def test_static_runs_without_yara_but_says_rules_are_not_checked(monkeypatch):
    monkeypatch.setitem(sys.modules, "yara", None)

    available, reason = StaticAnalyzer().availability()

    assert available is True and "yara-python" in reason and "YARA rules are not checked" in reason


# ----------------------------------------------------------------------- disk

def test_disk_says_when_pytsk3_is_not_installed(monkeypatch):
    monkeypatch.setitem(sys.modules, "pytsk3", None)

    assert DiskAnalyzer().availability() == (False, "The pytsk3 library (The Sleuth Kit) is not installed.")


@pytest.mark.parametrize("error", [ImportError("DLL load failed while importing pytsk3: blocked"),
                                   OSError("[WinError 4551] An Application Control policy has blocked this file")])
def test_disk_says_when_pytsk3_is_installed_but_blocked(monkeypatch, error):
    real = importlib.import_module

    def blocked(name, *args):
        if name == "pytsk3":
            raise error
        return real(name, *args)

    monkeypatch.delitem(sys.modules, "pytsk3", raising=False)
    monkeypatch.setattr(importlib, "import_module", blocked)

    available, reason = DiskAnalyzer().availability()

    assert available is False
    assert "installed but could not be loaded" in reason and "Smart App Control" in reason
    assert "WinError" not in reason                     # the raw error goes to the log only


# -------------------------------------------------------------------- dynamic

def test_an_unconfigured_sandbox_is_never_contacted(platform, cape):
    assert connected() == (False, modules.NO_SANDBOX)
    assert cape.requests == []


def test_a_sandbox_with_machines_is_available(sandbox_on, cape):
    cape.override = lambda request: (httpx.Response(200, json={"error": [], "data": {
        "machines": {"total": 2, "available": 1}, "tasks": {}}}) if request.url.path == "/apiv2/cuckoo/status/" else None)

    assert connected() == (True, "")
    assert cape.paths() == ["/apiv2/cuckoo/status/"]


@pytest.mark.parametrize("answer, expected", [
    (lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused")), "The sandbox could not be reached."),
    (lambda r: httpx.Response(401, json={"detail": "bad token"}), "The sandbox refused the server's credentials."),
    (lambda r: httpx.Response(500, text="boom"), "The sandbox returned an unexpected answer."),
    (lambda r: httpx.Response(200, text="<html>not CAPE</html>"), "The sandbox returned an unexpected answer."),
    (lambda r: httpx.Response(200, json={"error": [], "data": {"machines": {"total": 0, "available": 0}}}),
     "The sandbox reports no analysis machines."),
])
def test_a_configured_sandbox_that_cannot_run_samples_is_unavailable(sandbox_on, cape, answer, expected):
    cape.override = answer

    available, reason = connected()

    assert (available, reason) == (False, expected)
    assert URL not in reason and "cape.internal" not in reason and TOKEN not in reason


@pytest.mark.parametrize("answer", [
    lambda r: httpx.Response(200, json={"error": True, "error_value": "Cuckoo Status API is disabled"}),
    lambda r: httpx.Response(404, text="not found"),
])
def test_a_sandbox_without_its_status_call_is_available_because_it_answered(sandbox_on, cape, answer):
    cape.override = answer

    assert connected() == (True, "")


def test_the_answer_is_remembered_for_a_short_while(sandbox_on, cape, monkeypatch):
    cape.override = lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused"))
    connected()
    connected()
    assert len(cape.requests) == 1

    monkeypatch.setattr(modules, "STATUS_SECONDS", 0)
    connected()
    assert len(cape.requests) == 2


def test_changing_the_sandbox_settings_asks_again(sandbox_on, cape, monkeypatch):
    cape.override = lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused"))
    assert connected()[0] is False
    cape.override = None                                  # now it answers (status call not offered)
    monkeypatch.setattr(modules.settings, "SANDBOX_API_URL", URL + "/")

    assert connected() == (True, "")


def test_waiting_jobs_do_not_depend_on_the_connection_check(sandbox_on, cape):
    """The poller uses the settings-only check, so a short outage does not fail jobs."""
    cape.override = lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused"))

    assert modules.availability("dynamic") == (True, "")
    assert cape.requests == []


def test_the_api_reports_and_enforces_the_connection(sandbox_on, cape):
    api = Api(sandbox_on)
    cape.override = lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused"))
    up = api.upload(PE_BYTES, "a.exe").json()
    jobs.run_pending()

    listed = {m["name"]: m for m in api.get("/api/modules").json()}
    refused = api.client.post("/api/jobs", headers=api.analyst, json={
        "submission_id": up["submission_id"], "module": "dynamic", "confirm_execution": True})

    assert (listed["dynamic"]["available"], listed["dynamic"]["reason"]) == (
        False, "The sandbox could not be reached.")
    assert refused.status_code == 409 and "could not be reached" in refused.json()["detail"]
    assert analyzers.availability("network") == (True, "")
