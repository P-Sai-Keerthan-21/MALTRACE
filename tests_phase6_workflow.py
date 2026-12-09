"""
Phase 6: the unified workflow, end to end through the HTTP API.

One case goes through every module that can run here: static analysis of a file, a
network capture, a disk image (Linux, where pytsk3 loads) and the sandbox (a stand-in
that answers like CAPE). Then the indicators, ATT&CK mappings, assessment and report
are checked to combine all of them.
"""
import hashlib
import json

import pytest

from backend import database, jobs, modules, sandbox
from static_analysis_engine.tests import disk_image_factory as factory
from tests_phase3_api import Api, reset_limits  # noqa: F401 - reset_limits is a fixture
from tests_phase3_core import PE_BYTES, platform  # noqa: F401 - platform is a fixture
from tests_phase3_dynamic import cape, cape_report, sandbox_on  # noqa: F401 - fixtures
from tests_phase3_network import CLIENT, answer, query, save

PE_SHA256 = hashlib.sha256(PE_BYTES).hexdigest()


@pytest.fixture
def api(sandbox_on):
    return Api(sandbox_on)


def traffic(tmp_path):
    """A host that looks up 20 names that do not exist, then the sandbox's command server."""
    packets = []
    for number in range(20):
        packets += [query(f"missing{number}.example.com"), answer(f"missing{number}.example.com", rcode=3)]
    packets += [query("bad.example.com", CLIENT), answer("bad.example.com", CLIENT)]
    return save(tmp_path, packets).read_bytes()


def disk_available():
    return modules.availability("disk")[0]


def finish(api):
    """Run everything that is queued: local workers, then two rounds of the sandbox poller."""
    jobs.run_pending()
    sandbox.step()
    sandbox.step()


def test_one_case_through_every_module(api, cape, tmp_path):
    # 1-6: a case, then evidence uploaded into it: validated, hashed, stored, a job each
    case_id = api.client.post("/api/cases", headers=api.analyst, json={"title": "Incident 42"}).json()["id"]
    file_up = api.upload(PE_BYTES, "invoice.exe", case_id=case_id).json()
    capture_up = api.upload(traffic(tmp_path), "traffic.pcap", case_id=case_id).json()
    assert (file_up["sha256"], file_up["kind"], capture_up["kind"]) == (PE_SHA256, "file", "pcap")
    uploads = [file_up, capture_up]
    if disk_available():
        image = factory.build_mbr_disk([factory.build_fat16(factory.suspicious_tree(), hidden_sectors=2048)])
        uploads.append(api.upload(image, "seized.dd", case_id=case_id).json())
    for up in uploads:
        assert [job["status"] for job in up["jobs"]] == ["queued"], up

    # 8: dynamic analysis only when asked for, with confirmation. The sandbox saw the file
    # contact bad.example.com and drop a copy of itself.
    report = cape_report()
    report["dropped"][0]["sha256"] = PE_SHA256
    cape.reports = {7: report}
    dynamic = api.client.post("/api/jobs", headers=api.analyst, json={
        "submission_id": file_up["submission_id"], "module": "dynamic", "confirm_execution": True})
    assert dynamic.status_code == 202, dynamic.text

    # 7, 9, 10: every module runs
    finish(api)
    case = api.get(f"/api/cases/{case_id}").json()
    ran = {(job["file_name"], job["module"]): job["status"] for job in case["jobs"]}
    expected = {("invoice.exe", "static"), ("invoice.exe", "dynamic"), ("traffic.pcap", "network")}
    if disk_available():
        expected.add(("seized.dd", "disk"))
    assert set(ran) == expected and set(ran.values()) <= {"success", "partial"}, ran

    # 11-12: indicators are consolidated across modules
    (bad,) = api.get("/api/iocs?q=bad.example.com&type=domain").json()["items"]
    sightings = api.get(f"/api/iocs/{bad['id']}").json()["sightings"]["items"]
    assert {(s["file_name"], s["module"]) for s in sightings} == {
        ("traffic.pcap", "network"), ("invoice.exe", "dynamic")}
    assert all(s["case_id"] == case_id for s in sightings)

    # a hash one module found is linked to the same file uploaded as evidence
    (dropped,) = api.get(f"/api/iocs?type=sha256&q={PE_SHA256}").json()["items"]
    detail = api.get(f"/api/iocs/{dropped['id']}").json()
    assert [e["evidence_id"] for e in detail["stored_evidence"]] == [file_up["evidence_id"]]
    assert detail["stored_evidence"][0]["file_names"] == ["invoice.exe"]
    if disk_available():                     # the image holds a copy of the same file
        assert "disk" in {s["module"] for s in detail["sightings"]["items"]}

    # 13: ATT&CK, each mapping with its basis and the analysis that justifies it
    techniques = {(t["technique_id"], t["basis"], t["module"]) for t in case["assessment"]["techniques"]}
    assert {("T1055", "capability", "static"), ("T1568.002", "observed", "network"),
            ("T1547", "observed", "dynamic")} <= techniques

    # 14: an explainable assessment: the highest verdict, its reasons, and what ran
    assessment = case["assessment"]
    assert assessment["verdict"] == "likely_malicious"
    assert {(r["file_name"], r["module"]) for r in assessment["reasons"]} >= {
        ("invoice.exe", "static"), ("invoice.exe", "dynamic")}
    assert {(c["file_name"], c["module"], c["status"]) for c in assessment["coverage"]} >= {
        ("invoice.exe", "static", "success"), ("invoice.exe", "dynamic", "success"),
        ("traffic.pcap", "network", "success")}

    # 15: the report combines all of it
    made = api.client.post(f"/api/cases/{case_id}/reports", headers=api.analyst, json={}).json()
    content = api.get(f"/api/reports/{made['id']}").json()["content"]
    assert {f["module"] for f in content["findings"]} >= {"network", "dynamic"}
    assert {m["module"] for m in content["yara_matches"]} >= {"static", "dynamic"}
    bad_entry = next(i for i in content["indicators"] if i["value"] == "bad.example.com")
    assert sorted(bad_entry["files"]) == ["invoice.exe", "traffic.pcap"]
    assert {t["technique_id"] for t in content["attack_techniques"]} >= {"T1055", "T1568.002", "T1547"}
    assert len(content["evidence"]) == len(uploads)
    html = api.get(f"/api/reports/{made['id']}/download?format=html").text
    assert "bad[.]example[.]com" in html and "bad.example.com" not in html

    # and every step that changes something is in the audit trail
    actions = {e["action"] for e in api.client.get("/api/audit?limit=200", headers=api.admin).json()["items"]}
    assert {"case_created", "evidence_uploaded", "job_requested", "sandbox_submitted",
            "report_generated", "report_downloaded"} <= actions


def test_analyses_from_the_original_upload_route_join_the_shared_indicators(api):
    response = api.client.post("/api/analyze", headers=api.analyst, files={"file": ("old.exe", PE_BYTES)})
    assert response.status_code == 200, response.text
    job = api.get(f"/api/jobs/{response.json()['analysis_id']}").json()

    assert (job["module"], job["status"], job["case_id"]) == ("static", "success", None)
    found = api.get("/api/iocs").json()["items"]
    assert found, "the static engine's indicators are in the shared store"
    sightings = api.get(f"/api/iocs/{found[0]['id']}").json()["sightings"]["items"]
    assert any(s["job_id"] == job["id"] for s in sightings)


def test_a_hash_that_is_no_stored_file_has_no_evidence_link(api):
    api.upload(PE_BYTES, "a.exe")
    jobs.run_pending()
    other = "ab" * 32
    with database.db_session() as conn:
        conn.execute("INSERT INTO iocs (type, value, first_seen_at) VALUES ('sha256', ?, '2026-01-01T00:00:00Z')",
                     (other,))
        ioc_id = conn.execute("SELECT id FROM iocs WHERE value = ?", (other,)).fetchone()[0]
    domain = api.get("/api/iocs?type=domain").json()["items"]

    assert api.get(f"/api/iocs/{ioc_id}").json()["stored_evidence"] == []
    if domain:
        assert api.get(f"/api/iocs/{domain[0]['id']}").json()["stored_evidence"] == []


def test_each_module_takes_its_own_kind_of_evidence(api, tmp_path):
    """Valid inputs: static any file; network a capture; disk a RAW image; dynamic an ordinary file."""
    file_up = api.upload(PE_BYTES, "a.exe").json()
    capture_up = api.upload(traffic(tmp_path), "t.pcap").json()
    image_up = api.upload(b"\0" * 4096, "blank.dd").json()

    assert [j["module"] for j in file_up["jobs"]] == ["static"]
    assert [j["module"] for j in capture_up["jobs"]] == ["network"]
    disk_jobs = [j["module"] for j in image_up["jobs"]]
    assert disk_jobs == (["disk"] if disk_available() else [])
    if not disk_available():
        assert image_up["unavailable"][0]["module"] == "disk"

    refused = api.client.post("/api/jobs", headers=api.analyst, json={
        "submission_id": capture_up["submission_id"], "module": "dynamic", "confirm_execution": True})
    assert refused.status_code == 400 and "ordinary files" in refused.json()["detail"]
    unconfirmed = api.client.post("/api/jobs", headers=api.analyst, json={
        "submission_id": file_up["submission_id"], "module": "dynamic"})
    assert unconfirmed.status_code == 400
    assert json.loads(unconfirmed.text)["detail"].startswith("Dynamic analysis runs the file")
