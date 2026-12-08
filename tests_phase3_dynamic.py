"""
Phase 3: dynamic analysis through a CAPE sandbox.

There is no CAPE server here. The sandbox is a stand-in built from CAPEv2's published
API (web/apiv2/views.py), served through httpx's mock transport.
"""
import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import partial

import httpx
import pytest
from pydantic import SecretStr

from backend import config, errors, jobs, modules, sandbox, worker
from backend.analyzers import dynamic, result as module_result
from backend.analyzers.dynamic import DynamicAnalyzer
from backend.analyzers.dynamic.client import CapeClient, SandboxError
from backend.config import Settings, settings
from tests_phase3_api import Api
from tests_phase3_core import PCAP_HEAD, PE_BYTES, platform  # noqa: F401  (fixture)

URL = "https://cape.internal.test:8000"
TOKEN = "unit-test-token"


class FakeCape:
    """Answers like CAPE's apiv2. Change the attributes to make it misbehave."""

    def __init__(self):
        self.requests = []
        self.task_ids = [7]
        self.states = {7: "reported"}
        self.reports = {7: {"info": {"id": 7}}}
        self.override = None            # callable(request) -> Response or None

    @property
    def transport(self):
        return httpx.MockTransport(self._answer)

    def _answer(self, request):
        request.read()
        self.requests.append(request)
        if self.override:
            response = self.override(request)
            if response is not None:
                return response
        parts = request.url.path.strip("/").split("/")
        if parts == ["apiv2", "tasks", "create", "file"]:
            return httpx.Response(200, json={"error": [], "errors": [], "data": {"task_ids": self.task_ids}})
        if parts[:3] == ["apiv2", "tasks", "view"]:
            task_id = int(parts[3])
            return httpx.Response(200, json={"error": False,
                                             "data": {"id": task_id, "status": self.states[task_id]}})
        if parts[:4] == ["apiv2", "tasks", "get", "report"]:
            return httpx.Response(200, json=self.reports[int(parts[4])])
        return httpx.Response(404, text="not found")

    def paths(self):
        return [request.url.path for request in self.requests]


@pytest.fixture
def cape():
    return FakeCape()


def client_for(cape, token=TOKEN):
    return CapeClient(URL, token, transport=cape.transport)


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "0a1b.quarantine"
    path.write_bytes(b"MZ-not-really")
    return path


# ------------------------------------------------------------------------- client

def test_submission_sends_the_file_under_its_name_with_an_explicit_route(cape, sample):
    cape.task_ids = [7, 8]

    assert client_for(cape).submit(sample, "invoice.docm", timeout=120, route="none") == [7, 8]

    request = cape.requests[0]
    assert (request.method, request.url.path) == ("POST", "/apiv2/tasks/create/file/")
    assert request.headers["authorization"] == f"Token {TOKEN}"
    body = request.content
    assert b'name="file"; filename="invoice.docm"' in body
    assert b"MZ-not-really" in body
    assert b'name="route"\r\n\r\nnone\r\n' in body
    assert b'name="timeout"\r\n\r\n120\r\n' in body
    for never_sent in (b'name="options"', b'name="tags"', b'name="machine"', b".quarantine"):
        assert never_sent not in body


def test_no_token_means_no_authorization_header(cape, sample):
    client_for(cape, token="").submit(sample, "a.exe", timeout=60, route="none")
    assert "authorization" not in cape.requests[0].headers


@pytest.mark.parametrize("answer", [
    httpx.Response(200, json={"error": True, "error_value": f"Machine 'x' does not exist at {URL}"}),
    httpx.Response(200, json={"error": [], "data": {"task_ids": []}}),
    httpx.Response(200, json={"error": [], "data": {"task_id": 7}}),
    httpx.Response(200, json={"error": [], "data": {"task_ids": ["7; rm"]}}),
    httpx.Response(200, text="<html>You do not have permission</html>"),
    httpx.Response(401, json={"detail": f"Invalid token {TOKEN}"}),
    httpx.Response(302, headers={"location": "https://elsewhere.example/"}),
    httpx.Response(500, text="Traceback /opt/CAPEv2/web"),
])
def test_a_bad_submission_answer_raises_a_message_that_gives_nothing_away(cape, sample, answer):
    cape.override = lambda request: answer

    with pytest.raises(SandboxError) as failure:
        client_for(cape).submit(sample, "a.exe", timeout=60, route="none")

    message = str(failure.value)
    for private in ("cape.internal", TOKEN, "CAPEv2", "Machine", "elsewhere"):
        assert private not in message
    assert len(cape.requests) == 1                      # no redirect followed, nothing sent twice


def test_an_unreachable_sandbox_raises_the_same_kind_of_error(cape, sample):
    def refuse(request):
        raise httpx.ConnectError(f"cannot connect to {URL}", request=request)

    cape.override = refuse
    with pytest.raises(SandboxError) as failure:
        client_for(cape).submit(sample, "a.exe", timeout=60, route="none")
    assert str(failure.value) == "The sandbox could not be reached."
    assert not failure.value.permanent


def test_status_is_read_from_the_task(cape):
    cape.states = {7: "processing"}
    assert client_for(cape).status(7) == "processing"
    assert cape.paths() == ["/apiv2/tasks/view/7/"]


def test_report_is_written_to_a_file(cape, tmp_path):
    cape.reports = {7: {"info": {"id": 7}, "signatures": []}}
    target = tmp_path / "report.json"

    client_for(cape).download_report(7, target, max_bytes=1_000_000)

    assert json.loads(target.read_text(encoding="utf-8")) == cape.reports[7]
    assert cape.paths() == ["/apiv2/tasks/get/report/7/"]


def test_a_report_over_the_limit_is_a_permanent_failure_and_leaves_no_file(cape, tmp_path):
    cape.reports = {7: {"info": {"id": 7}, "padding": "x" * 5000}}
    target = tmp_path / "report.json"

    with pytest.raises(SandboxError) as failure:
        client_for(cape).download_report(7, target, max_bytes=1000)

    assert failure.value.permanent
    assert not target.exists()


@pytest.mark.parametrize("answer", [
    httpx.Response(200, json={"error": True, "error_value": "Task is still being analyzed"}),
    httpx.Response(200, text="<html>error</html>", headers={"content-type": "text/html"}),
    httpx.Response(404, text="not found"),
])
def test_an_answer_that_is_not_a_report_is_refused(cape, tmp_path, answer):
    cape.override = lambda request: answer
    target = tmp_path / "report.json"

    with pytest.raises(SandboxError):
        client_for(cape).download_report(7, target, max_bytes=1_000_000)

    assert not target.exists()


# ------------------------------------------------------------------ report mapping

GUEST = "ZQ-GUEST-07"
SHA_DROPPED = "a" * 64
SHA_PAYLOAD = "b" * 64


def cape_report():
    """The parts of report.json the platform reads, with the key names CAPEv2 writes."""
    return {
        "info": {"id": 7, "started": "2026-12-08 10:00:00", "ended": "2026-12-08 10:02:00", "duration": 120,
                 "package": "exe", "version": "2.5-CAPE",
                 "machine": {"name": GUEST, "label": GUEST, "manager": "KVM", "platform": "windows"}},
        "malscore": 8.5,
        "detections": [{"family": "Emotet", "details": [{"Yara": SHA_PAYLOAD}, {"Behavior": ""}]}],
        "signatures": [
            {"name": "persistence_autorun", "description": "Installs itself for autorun", "severity": 3,
             "families": [], "data": [{"key": "secret-mark"}]},
            {"name": "antidebug", "description": "Checks for a debugger", "severity": 1},
        ],
        "behavior": {
            "processes": [{"process_id": 400, "parent_id": 300, "process_name": "sample.exe",
                           "module_path": "C:\\Users\\x\\sample.exe", "first_seen": "2026-12-08 10:00:01,000",
                           "environ": {"CommandLine": "sample.exe -silent", "ComputerName": GUEST},
                           "calls": [{"api": "NtCreateFile"}, {"api": "RegSetValueExW"}]}],
            "summary": {"write_files": ["C:\\ProgramData\\drop.dll"], "delete_files": ["C:\\tmp\\a"],
                        "write_keys": ["HKEY_LOCAL_MACHINE\\Software\\Run\\x"], "delete_keys": [],
                        "executed_commands": ["cmd.exe /c whoami"], "mutexes": ["Global\\m1"],
                        "created_services": ["evilsvc"], "started_services": ["evilsvc"]},
        },
        "network": {
            "hosts": [{"ip": "93.184.216.34"}, {"ip": "192.168.56.1"}],
            "domains": [{"domain": "bad.example.com", "ip": "93.184.216.34"}],
            "dns": [{"request": "bad.example.com", "type": "A",
                     "answers": [{"type": "A", "data": "93.184.216.34"}]}],
            "http": [{"method": "GET", "host": "bad.example.com", "port": 80,
                      "uri": "http://bad.example.com/gate.php", "user-agent": "Mozilla/5.0"}],
            "tcp": [{"src": "192.168.56.101", "sport": 49000, "dst": "93.184.216.34", "dport": 443},
                    {"src": "192.168.56.101", "sport": 49001, "dst": "192.168.56.1", "dport": 2042}],
            "udp": [],
        },
        "dropped": [{"name": ["drop.dll"], "guest_paths": ["C:\\ProgramData\\drop.dll"], "size": 10,
                     "sha256": SHA_DROPPED, "type": "PE32 DLL"}],
        "CAPE": {"payloads": [{"cape_type": "Emotet Payload", "size": 20, "sha256": SHA_PAYLOAD,
                               "cape_yara": [{"name": "Emotet"}]}],
                 "configs": [{"Emotet": {"C2": ["93.184.216.34:443"]}}]},
        "debug": {"errors": [f"error on {GUEST}"]},
    }


def analyse(tmp_path, *reports, **options):
    folder = tmp_path / "reports"
    folder.mkdir()
    for number, report in enumerate(reports, 1):
        text = report if isinstance(report, str) else json.dumps(report)
        (folder / f"report_{number}.json").write_text(text, encoding="utf-8")
    options.setdefault("network_route", "none")
    raw = DynamicAnalyzer().run(folder, "sample.exe", options)
    return module_result.validate(raw, "dynamic")


def test_a_detected_family_is_likely_malicious(tmp_path):
    result = analyse(tmp_path, cape_report())

    assert (result["status"], result["verdict"], result["highest_severity"]) == (
        "success", "likely_malicious", "high")
    assert [(f["key"], f["severity"]) for f in result["findings"]] == [
        ("dynamic.family", "high"),
        ("dynamic.signature.persistence_autorun", "high"),
        ("dynamic.signature.antidebug", "low"),
    ]
    assert "Emotet" in result["findings"][0]["title"]
    task = result["details"]["tasks"][0]
    assert task["sandbox_score"] == 8.5
    assert task["processes"] == [{"pid": 400, "parent_pid": 300, "name": "sample.exe",
                                  "command_line": "sample.exe -silent",
                                  "first_seen": "2026-12-08 10:00:01,000", "api_calls": 2}]
    assert task["files_written"] == ["C:\\ProgramData\\drop.dll"]
    assert task["commands"] == ["cmd.exe /c whoami"]
    assert task["dropped_files"] == [{"name": "drop.dll", "size": 10, "sha256": SHA_DROPPED, "type": "PE32 DLL"}]
    assert task["config_families"] == ["Emotet"]
    assert result["yara_matches"] == [{"rule": "Emotet", "severity": "medium", "category": "sandbox_payload",
                                       "description": None, "target": f"payload:{SHA_PAYLOAD}"}]
    assert result["details"]["network_route"] == "none"
    assert result["details"]["limitations"]


def test_indicators_leave_out_the_sandbox_network_and_the_guest(tmp_path):
    result = analyse(tmp_path, cape_report())

    found = {(i["type"], i["value"]): i["severity"] for i in result["indicators"]}
    assert found == {
        ("ipv4", "93.184.216.34"): "info",
        ("domain", "bad.example.com"): "info",
        ("url", "http://bad.example.com/gate.php"): "info",
        ("sha256", SHA_DROPPED): "info",
        ("sha256", SHA_PAYLOAD): "medium",
    }
    text = json.dumps(result)
    for private in ("192.168.56", GUEST, "KVM", "2.5-CAPE", "secret-mark"):
        assert private not in text
    assert any("errors" in warning for warning in result["warnings"])


@pytest.mark.parametrize("severities, verdict", [
    ([3, 1], "suspicious"), ([2, 1], "informational"), ([], "no_detections"),
])
def test_verdict_follows_the_strongest_signature_when_no_family_is_named(tmp_path, severities, verdict):
    report = cape_report()
    report["detections"] = []
    report["CAPE"] = {}
    report["signatures"] = [{"name": f"s{i}", "severity": level} for i, level in enumerate(severities)]
    assert analyse(tmp_path, report)["verdict"] == verdict


def test_nothing_having_run_is_not_a_clean_result(tmp_path):
    result = analyse(tmp_path, {"info": {"id": 7}, "behavior": {"processes": []}})

    assert (result["status"], result["verdict"]) == ("partial", "not_assessed")
    assert any("may not have run" in warning for warning in result["warnings"])


def test_several_tasks_are_combined_and_failed_ones_make_it_partial(tmp_path):
    quiet = {"info": {"id": 8}, "behavior": {"processes": [{"process_id": 1}]}}

    result = analyse(tmp_path, quiet, cape_report(), failed_tasks=1)

    assert (result["status"], result["verdict"]) == ("partial", "likely_malicious")
    assert result["details"]["task_count"] == 3
    assert len(result["details"]["tasks"]) == 2
    assert any("1 of 3" in warning for warning in result["warnings"])


@pytest.mark.parametrize("report", ["not json", "[1, 2]", '{"error_value": "x"}', '{"info": 5}'])
def test_unreadable_reports_end_in_an_error_not_a_crash(tmp_path, report):
    result = analyse(tmp_path, report)

    assert (result["status"], result["verdict"]) == ("error", "not_assessed")
    assert result["errors"]


def test_a_hostile_report_is_tolerated_escaped_and_capped(tmp_path):
    evil = "\u202e\x00\n<script>" + "A" * 5000
    report = {
        "info": {"id": 1, "started": 5, "machine": "x", "duration": "long"},
        "malscore": "high",
        "detections": "Emotet",
        "signatures": [None, "x", {"name": evil, "severity": "3"}, {"name": 5, "severity": 99}],
        "behavior": {"processes": [None, {"process_id": "x", "calls": 7, "environ": []}]
                                  + [{"process_id": i, "process_name": evil} for i in range(5000)],
                     "summary": {"write_files": [evil] * 5000 + [None, 4], "mutexes": "x"}},
        "network": {"hosts": [None, {"ip": evil}, {"ip": 7}], "domains": 3,
                    "dns": [{"request": evil, "answers": "x"}], "http": [{"uri": 9}], "tcp": [{"dst": None}]},
        "dropped": {"sha256": "x"},
        "CAPE": [1],
    }

    result = analyse(tmp_path, report)

    text = json.dumps(result, ensure_ascii=False)
    assert "\u202e" not in text and "\x00" not in text
    task = result["details"]["tasks"][0]
    assert len(task["processes"]) <= 200 and len(task["files_written"]) <= 200
    assert task["process_count"] == 5001
    assert len(json.dumps(result)) <= 15 * 1024 * 1024
    assert all(len(i["value"]) <= 2048 for i in result["indicators"])


def test_a_result_stays_within_the_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(dynamic, "MAX_RESULT_BYTES", 3000)

    result = analyse(tmp_path, cape_report())

    assert len(json.dumps(result)) <= 3000
    assert result["status"] == "partial"


def test_very_many_indicators_are_capped_quickly(tmp_path):
    report = {"info": {"id": 1}, "network": {"domains": [{"domain": f"d{i}.example.com"} for i in range(60_000)]}}

    started = time.monotonic()
    result = analyse(tmp_path, report)

    assert time.monotonic() - started < 15
    assert len(result["indicators"]) == 5000
    assert any("indicators" in warning for warning in result["warnings"])


# ---------------------------------------------------------------- jobs and polling

@pytest.fixture
def sandbox_on(platform, cape, monkeypatch):
    """A platform with a sandbox configured, answered by the stand-in."""
    monkeypatch.setattr(settings, "SANDBOX_ENABLED", True)
    monkeypatch.setattr(settings, "SANDBOX_API_URL", URL)
    monkeypatch.setattr(settings, "SANDBOX_API_KEY", SecretStr(TOKEN))
    monkeypatch.setattr(sandbox, "CapeClient", partial(CapeClient, transport=cape.transport))
    cape.reports = {7: cape_report()}
    return platform


def request_dynamic(platform, name="dropper.exe"):
    uploaded = platform.ingest(PE_BYTES, name)
    return jobs.request_job(uploaded["submission_id"], "dynamic", platform.analyst, confirm_execution=True)


def age(platform, job_id, seconds):
    """Pretend the job started this long ago."""
    started = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")
    conn = sqlite3.connect(platform.db)
    with conn:
        conn.execute("UPDATE analysis_jobs SET started_at = ? WHERE id = ?", (started, job_id))
    conn.close()


def state_of(job):
    current = jobs.get_job(job["id"])
    return current["status"], current["stage"], current["error"]


def test_dynamic_is_off_until_a_sandbox_is_configured(platform):
    assert modules.availability("dynamic") == (False, "No sandbox is configured on this server.")
    uploaded = platform.ingest(PE_BYTES, "a.exe")
    with pytest.raises(errors.Conflict):
        jobs.request_job(uploaded["submission_id"], "dynamic", platform.analyst, confirm_execution=True)


@pytest.mark.parametrize("setting, value", [
    ("SANDBOX_PROVIDER", "cuckoo"), ("SANDBOX_API_URL", "ftp://cape.test"), ("SANDBOX_API_URL", "cape.test:8000"),
    ("SANDBOX_API_URL", "https://user:pw@cape.test"), ("SANDBOX_CA_BUNDLE", "no-such-file.pem"),
])
def test_settings_that_cannot_work_keep_it_off(sandbox_on, monkeypatch, setting, value):
    assert modules.availability("dynamic") == (True, "")
    monkeypatch.setattr(settings, setting, value)
    available, reason = modules.availability("dynamic")
    assert not available and "cape.test" not in reason and "pw" not in reason


def test_a_request_needs_confirmation_and_an_ordinary_file(sandbox_on, monkeypatch):
    uploaded = sandbox_on.ingest(PE_BYTES, "a.exe")
    with pytest.raises(errors.InvalidRequest, match="confirm_execution"):
        jobs.request_job(uploaded["submission_id"], "dynamic", sandbox_on.analyst)
    capture = sandbox_on.ingest(PCAP_HEAD, "traffic.pcap")
    with pytest.raises(errors.InvalidRequest, match="ordinary files"):
        jobs.request_job(capture["submission_id"], "dynamic", sandbox_on.analyst, confirm_execution=True)
    monkeypatch.setattr(settings, "SANDBOX_MAX_FILE_BYTES", 10)
    with pytest.raises(errors.TooLarge):
        jobs.request_job(uploaded["submission_id"], "dynamic", sandbox_on.analyst, confirm_execution=True)


def test_uploading_never_starts_dynamic_analysis(sandbox_on):
    assert [job["module"] for job in sandbox_on.ingest(PE_BYTES, "a.exe")["jobs"]] == ["static"]


def test_local_workers_never_take_a_sandbox_job(sandbox_on, cape):
    job = request_dynamic(sandbox_on)

    jobs.run_pending()

    assert state_of(job) == ("queued", None, None)
    assert cape.requests == []


def test_a_job_is_submitted_followed_and_imported(sandbox_on, cape):
    job = request_dynamic(sandbox_on)
    cape.states = {7: "pending"}

    sandbox.step()

    assert state_of(job) == ("running", "sandbox_running", None)
    submission = cape.requests[0].content
    assert b'filename="dropper.exe"' in submission and b'name="route"\r\n\r\nnone\r\n' in submission
    ((ref,),) = sandbox_on.query("SELECT external_ref FROM analysis_jobs WHERE id = ?", job["id"])
    assert json.loads(ref) == {"tasks": [7], "route": "none"}
    ((actor, details),) = sandbox_on.query(
        "SELECT actor_name, details_json FROM audit_events WHERE action = 'sandbox_submitted'")
    assert actor == "analyst_t" and json.loads(details)["task_ids"] == [7]

    cape.states = {7: "reported"}
    sandbox.step()

    assert state_of(job) == ("success", None, None)
    assert jobs.get_job(job["id"])["verdict"] == "likely_malicious"
    result = jobs.get_result(job["id"])
    assert result["findings"][0]["key"] == "dynamic.family"
    assert sandbox_on.query("SELECT COUNT(*) FROM ioc_sightings WHERE job_id = ?", job["id"])[0][0] == 5
    assert sandbox_on.query("SELECT rule FROM yara_matches WHERE job_id = ?", job["id"]) == [("Emotet",)]
    everything = json.dumps([jobs.get_job(job["id"]), result])
    for private in ("cape.internal", TOKEN, ".quarantine", str(sandbox_on.root)):
        assert private not in everything
    assert not [p for p in (config.WORK_DIR / "jobs").rglob("*")]
    assert sum(path.endswith("/create/file/") for path in cape.paths()) == 1


@pytest.mark.parametrize("state", ["failed_analysis", "failed_processing", "failed_reporting", "banned"])
def test_a_task_the_sandbox_gives_up_on_fails_the_job(sandbox_on, cape, state):
    job = request_dynamic(sandbox_on)
    cape.states = {7: state}

    sandbox.step()

    assert state_of(job) == ("failed", None, "The sandbox could not analyse this file.")


def test_every_task_is_followed_and_a_failed_one_gives_a_partial_result(sandbox_on, cape):
    job = request_dynamic(sandbox_on)
    cape.task_ids = [7, 8]
    cape.states = {7: "reported", 8: "running"}

    sandbox.step()
    assert state_of(job)[0] == "running"

    cape.states[8] = "failed_analysis"
    sandbox.step()

    assert state_of(job)[0] == "partial"
    assert jobs.get_result(job["id"])["details"]["task_count"] == 2


def test_trouble_while_waiting_is_waited_out_until_the_deadline(sandbox_on, cape):
    job = request_dynamic(sandbox_on)
    cape.states = {7: "running"}
    sandbox.step()

    def refuse(request):
        raise httpx.ConnectError("down", request=request)

    cape.override = refuse
    sandbox.step()
    assert state_of(job)[0] == "running"

    age(sandbox_on, job["id"], settings.SANDBOX_MAX_WAIT_SECONDS + 5)
    sandbox.step()
    assert state_of(job) == ("failed", None, "The sandbox could not be reached.")


def test_a_task_that_never_finishes_fails_at_the_deadline(sandbox_on, cape):
    job = request_dynamic(sandbox_on)
    cape.states = {7: "running"}
    sandbox.step()
    age(sandbox_on, job["id"], settings.SANDBOX_MAX_WAIT_SECONDS + 5)

    sandbox.step()

    assert state_of(job) == ("failed", None, "The sandbox did not finish in time.")


def test_a_failed_submission_is_not_sent_again(sandbox_on, cape):
    job = request_dynamic(sandbox_on)
    cape.override = lambda request: httpx.Response(500)

    sandbox.step()
    cape.override = None
    sandbox.step()

    assert state_of(job) == ("failed", None, "The sandbox returned an unexpected answer.")
    assert len(cape.requests) == 1
    assert sandbox_on.query("SELECT outcome FROM audit_events WHERE action = 'sandbox_submitted'") == [("failure",)]


def test_a_report_too_large_to_import_fails_the_job_at_once(sandbox_on, monkeypatch):
    job = request_dynamic(sandbox_on)
    monkeypatch.setattr(sandbox, "MAX_REPORT_BYTES", 100)

    sandbox.step()

    assert state_of(job) == ("failed", None, "The sandbox report is too large to import.")


def test_a_restart_resumes_what_was_submitted(sandbox_on, cape):
    job = request_dynamic(sandbox_on)
    cape.states = {7: "running"}
    sandbox.step()

    assert jobs.recover() == 0
    cape.states = {7: "reported"}
    sandbox.step()

    assert state_of(job)[0] == "success"
    assert sum(path.endswith("/create/file/") for path in cape.paths()) == 1


def test_a_shutdown_while_reading_the_report_leaves_the_job_to_be_resumed(sandbox_on, monkeypatch):
    job = request_dynamic(sandbox_on)
    reading, killed = threading.Event(), threading.Event()

    def child_that_gets_killed(*_args):
        reading.set()
        killed.wait(20)
        raise worker.WorkerError("Analysis failed.")

    with monkeypatch.context() as patched:
        patched.setattr(worker, "run_in_child", child_that_gets_killed)
        patched.setattr(worker, "terminate_all", killed.set)        # what a shutdown does
        dispatcher = jobs.Dispatcher(workers=1, poller=sandbox.step)
        dispatcher.start()
        assert reading.wait(30)
        dispatcher.stop()

    assert state_of(job)[0] == "running"
    jobs.recover()
    sandbox.step()
    assert state_of(job)[0] == "success"


def test_turning_the_sandbox_off_fails_waiting_jobs(sandbox_on, cape, monkeypatch):
    waiting = request_dynamic(sandbox_on)
    cape.states = {7: "running"}
    sandbox.step()
    queued = request_dynamic(sandbox_on, "second.exe")
    monkeypatch.setattr(settings, "SANDBOX_ENABLED", False)

    sandbox.step()

    for job in (waiting, queued):
        assert state_of(job) == ("failed", None, "No sandbox is configured on this server.")


def test_a_sample_that_is_not_retained_is_kept_until_the_sandbox_has_it(sandbox_on, monkeypatch):
    monkeypatch.setattr(settings, "QUARANTINE_RETAIN_SAMPLES", False)
    job = request_dynamic(sandbox_on)

    jobs.run_pending()                          # static finishes first
    assert sandbox_on.stored_files()
    sandbox.step()

    assert state_of(job)[0] == "success"
    assert not sandbox_on.stored_files()


def test_the_dispatcher_runs_the_sandbox_poller(sandbox_on):
    job = request_dynamic(sandbox_on)
    dispatcher = jobs.Dispatcher(workers=1, poller=sandbox.step)
    dispatcher.start()
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and state_of(job)[0] in ("queued", "running"):
            time.sleep(0.05)
    finally:
        dispatcher.stop()

    assert state_of(job)[0] == "success"


# -------------------------------------------------------------------- settings, API

def production(**changes):
    return Settings(_env_file=None, ENVIRONMENT="production", JWT_SECRET_KEY="k3Jd9sLq0PzXv7Bn2Mw8Rt5Yh1Cf4GaE",
                    DEFAULT_ADMIN_PASSWORD="Zq!7vNe2xLp9Wd", DEFAULT_ANALYST_PASSWORD="Hy#4mKt8bRs1Qc", **changes)


def test_certificate_checking_cannot_be_turned_off_in_production():
    assert production().SANDBOX_VERIFY_TLS is True
    with pytest.raises(ValueError, match="SANDBOX_VERIFY_TLS"):
        production(SANDBOX_VERIFY_TLS=False)


@pytest.mark.parametrize("route", ["", "  ", "none; rm", "x" * 65])
def test_the_network_route_cannot_be_blank_or_odd(route):
    with pytest.raises(ValueError):
        Settings(_env_file=None, SANDBOX_NETWORK_ROUTE=route)


def test_dynamic_analysis_over_http(sandbox_on, cape):
    api = Api(sandbox_on)
    uploaded = api.upload(PE_BYTES, "dropper.exe").json()
    listed = {m["name"]: m for m in api.get("/api/modules").json()}
    assert listed["dynamic"] == {"name": "dynamic", "available": True, "reason": ""}

    def request(**extra):
        return api.client.post("/api/jobs", headers=api.analyst,
                               json={"submission_id": uploaded["submission_id"], "module": "dynamic", **extra})

    assert request().status_code == 400
    for not_a_yes in ("true", 1, "yes"):
        assert request(confirm_execution=not_a_yes).status_code in (400, 422)
    accepted = request(confirm_execution=True)
    assert (accepted.status_code, accepted.json()["status"]) == (202, "queued")
    ((details,),) = sandbox_on.query("SELECT details_json FROM audit_events WHERE action = 'job_requested'")
    assert json.loads(details)["confirm_execution"] is True
    assert cape.requests == []                  # the request itself never waits for the sandbox
