"""
Phase 3: indicators, ATT&CK mappings, the case assessment and reports.

Static jobs run the real engine. Results of the other modules are stored as the job
runner stores them, so these tests need neither captures, images nor a sandbox.
"""
import hashlib
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from backend import database, jobs, reports, services, store
from backend.app import app
from backend.config import STATIC_ENGINE_DIR
from backend.intel import attack_map
from tests_phase3_api import Api, reset_limits  # noqa: F401 - reset_limits is a fixture
from tests_phase3_core import PCAP_HEAD, PE_BYTES, platform  # noqa: F401 - platform is a fixture


@pytest.fixture
def api(platform):
    return Api(platform)


def domain(value, severity="info", context="DNS query"):
    return {"type": "domain", "value": value, "severity": severity, "context": context}


def finding(key, severity="low", title="A finding", detail="detail"):
    return {"key": key, "severity": severity, "title": title, "detail": detail, "context": {}}


def module_result(module="network", **fields):
    return {"schema_version": "1.0", "module": module, "status": "success", "verdict": "no_detections",
            "highest_severity": None, "findings": [], "indicators": [], "yara_matches": [], "details": {},
            "warnings": [], "errors": [], **fields}


def analysed(api, name="a.pcap", case_id=None, **fields):
    """A capture whose network job has finished with the given result."""
    up = api.platform.ingest(PCAP_HEAD + name.encode(), name, case_id=case_id)
    (job,) = up["jobs"]
    jobs.save_module_result(job["id"], module_result(**fields))
    return {**up, "job_id": job["id"]}


def new_case(api, title="Incident 7"):
    return api.client.post("/api/cases", headers=api.analyst, json={"title": title}).json()["id"]


def case(api, case_id):
    response = api.get(f"/api/cases/{case_id}")
    assert response.status_code == 200, response.text
    return response.json()


# ------------------------------------------------------------------- indicators

def test_an_indicator_is_listed_once_with_where_it_was_seen(api):
    analysed(api, "one.pcap", indicators=[domain("bad.example.com")])
    analysed(api, "two.pcap", indicators=[domain("Bad.Example.com.", "medium")])

    body = api.get("/api/iocs").json()

    assert set(body) == {"total", "items", "limit", "offset"} and body["total"] == 1
    (item,) = body["items"]
    assert (item["type"], item["value"], item["sighting_count"], item["evidence_count"],
            item["highest_severity"]) == ("domain", "bad.example.com", 2, 2, "medium")
    assert item["first_seen_at"].endswith("Z")


def test_indicator_search_filters_by_type_text_and_case(api):
    mine = new_case(api)
    analysed(api, "one.pcap", case_id=mine, indicators=[
        domain("a_b.example.com"), {"type": "ipv4", "value": "93.184.216.34", "severity": "info", "context": ""}])
    analysed(api, "two.pcap", indicators=[domain("axb.example.com")])

    def values(query):
        return sorted(item["value"] for item in api.get(f"/api/iocs?{query}").json()["items"])

    assert values("type=ipv4") == ["93.184.216.34"]
    assert values("q=A_B") == ["a_b.example.com"]            # "_" is text here, not a wildcard
    assert values("q=%25") == []
    assert values(f"case_id={mine}") == ["93.184.216.34", "a_b.example.com"]
    assert values(f"case_id={mine}&type=domain&q=example") == ["a_b.example.com"]
    for query in ("type=nonsense", "limit=0", "q=" + "x" * 3000):
        assert api.get(f"/api/iocs?{query}").status_code == 400


def test_indicator_detail_names_the_evidence_that_has_it(api):
    mine = new_case(api)
    first = analysed(api, "one.pcap", case_id=mine, indicators=[domain("bad.example.com", "low")])
    analysed(api, "two.pcap", indicators=[domain("bad.example.com")])
    ioc_id = api.get("/api/iocs").json()["items"][0]["id"]

    body = api.get(f"/api/iocs/{ioc_id}").json()

    assert (body["type"], body["value"], body["sightings"]["total"]) == ("domain", "bad.example.com", 2)
    seen = {item["file_name"]: item for item in body["sightings"]["items"]}
    assert sorted(seen) == ["one.pcap", "two.pcap"]
    one = seen["one.pcap"]
    assert (one["job_id"], one["module"], one["case_id"], one["severity"], one["context"], one["sha256"]) == (
        first["job_id"], "network", mine, "low", "DNS query", first["sha256"])
    assert api.get(f"/api/iocs/{ioc_id}?limit=1").json()["sightings"]["total"] == 2
    for unknown in ("999999", "x", "-1", "9" * 40):
        assert api.get(f"/api/iocs/{unknown}").status_code == 404


# ------------------------------------------------------------------------ ATT&CK

def test_the_mapping_table_only_names_known_rules_and_techniques():
    rules = set()
    for path in (STATIC_ENGINE_DIR / "rules").glob("*.yar"):
        rules.update(re.findall(r"(?m)^rule (\w+)", path.read_text(encoding="utf-8")))

    assert set(attack_map.YARA_RULES) <= rules
    used = list(attack_map.YARA_RULES.values()) + list(attack_map.FINDINGS.values())
    assert set(used) == set(attack_map.TECHNIQUES)


def test_yara_matches_map_to_capabilities(api):
    up = api.platform.ingest(PE_BYTES, "dropper.exe")
    jobs.run_pending()
    rules = {row[0] for row in api.platform.query("SELECT rule FROM yara_matches")}

    techniques = case(api, up["case_id"])["assessment"]["techniques"]

    assert {t["evidence_key"] for t in techniques} == rules & set(attack_map.YARA_RULES) != set()
    for technique in techniques:
        assert (technique["basis"], technique["module"], technique["file_name"]) == (
            "capability", "static", "dropper.exe")
        assert technique["technique_id"] == attack_map.YARA_RULES[technique["evidence_key"]]
        assert technique["technique_name"] and technique["tactic"]


def test_findings_map_to_observed_techniques_and_others_map_to_nothing(api):
    mine = new_case(api)
    analysed(api, case_id=mine, findings=[finding("net.nxdomain_burst"), finding("net.unusual_port")],
             yara_matches=[{"rule": "PE_Process_Injection_APIs"}])

    (technique,) = case(api, mine)["assessment"]["techniques"]

    assert (technique["technique_id"], technique["basis"], technique["evidence_key"]) == (
        "T1568.002", "observed", "net.nxdomain_burst")


def test_a_sandbox_signature_maps_to_an_observed_technique(api):
    up = api.platform.ingest(PE_BYTES, "a.exe")
    with database.db_session() as conn:
        job = store.create_job(conn, up["submission_id"], "dynamic", api.platform.analyst)
    jobs.save_module_result(job, module_result(
        "dynamic", findings=[finding("dynamic.signature.deletes_shadow_copies", "high")]))

    assert api.platform.query("SELECT technique_id, basis FROM mitre_mappings") == [("T1490", "observed")]


def test_mappings_of_earlier_jobs_are_rebuilt_when_the_server_starts(api):
    analysed(api, findings=[finding("net.nxdomain_burst")])
    api.platform.ingest(PE_BYTES, "dropper.exe")
    jobs.run_pending()
    expected = api.platform.query("SELECT job_id, technique_id, basis, evidence_key FROM mitre_mappings ORDER BY 1, 2")
    assert len(expected) >= 2
    conn = sqlite3.connect(api.platform.db)
    with conn:
        conn.execute("DELETE FROM mitre_mappings")
        conn.execute("INSERT INTO mitre_mappings (job_id, technique_id, technique_name, basis, evidence_key) "
                     "SELECT id, 'T9999', 'stale', 'capability', 'old' FROM analysis_jobs LIMIT 1")
    conn.close()

    with TestClient(app):
        pass

    assert api.platform.query(
        "SELECT job_id, technique_id, basis, evidence_key FROM mitre_mappings ORDER BY 1, 2") == expected


# -------------------------------------------------------------------- assessment

def test_the_case_verdict_is_the_highest_one_with_its_reasons(api):
    mine = new_case(api)
    analysed(api, "quiet.pcap", case_id=mine, verdict="no_detections")
    loud = analysed(api, "loud.pcap", case_id=mine, verdict="suspicious", highest_severity="medium",
                    findings=[finding("net.nxdomain_burst", "medium", "Many failed lookups")])

    assessment = case(api, mine)["assessment"]

    assert (assessment["verdict"], assessment["highest_severity"]) == ("suspicious", "medium")
    (reason,) = assessment["reasons"]
    assert (reason["job_id"], reason["module"], reason["file_name"]) == (loud["job_id"], "network", "loud.pcap")
    assert reason["findings"] == [{"key": "net.nxdomain_burst", "severity": "medium", "title": "Many failed lookups"}]
    assert "score" not in assessment


def test_static_reasons_name_the_matching_rules(api):
    up = api.platform.ingest(PE_BYTES, "dropper.exe")
    jobs.run_pending()

    assessment = case(api, up["case_id"])["assessment"]

    assert assessment["verdict"] == "likely_malicious"
    (reason,) = assessment["reasons"]
    assert reason["yara_rules"] == sorted(r[0] for r in api.platform.query("SELECT DISTINCT rule FROM yara_matches"))


def test_coverage_says_what_ran_failed_or_was_not_run(api):
    up = api.platform.ingest(PE_BYTES, "a.exe")
    jobs.run_pending()
    mine = up["case_id"]
    broken = api.platform.ingest(PCAP_HEAD + b"broken", "broken.pcap", case_id=mine)["jobs"][0]["id"]
    jobs.fail_job(broken, "The analyzer stopped.")

    coverage = {(c["file_name"], c["module"]): c for c in case(api, mine)["assessment"]["coverage"]}

    assert sorted(coverage) == [("a.exe", "dynamic"), ("a.exe", "static"), ("broken.pcap", "network")]
    assert coverage[("a.exe", "static")]["status"] == "success"
    assert (coverage[("a.exe", "dynamic")]["status"], coverage[("a.exe", "dynamic")]["note"]) == (
        "not_run", "No sandbox is configured on this server.")
    failed = coverage[("broken.pcap", "network")]
    assert (failed["status"], failed["note"], failed["verdict"]) == ("failed", "The analyzer stopped.", None)


def test_a_later_failed_run_does_not_hide_an_earlier_result(api):
    mine = new_case(api)
    first = analysed(api, case_id=mine, verdict="suspicious", highest_severity="medium",
                     findings=[finding("net.nxdomain_burst", "medium")])
    again = jobs.request_job(first["submission_id"], "network", api.platform.analyst)
    jobs.fail_job(again["id"], "The analyzer stopped.")

    assessment = case(api, mine)["assessment"]

    assert assessment["verdict"] == "suspicious"
    (row,) = assessment["coverage"]
    assert (row["status"], row["job_id"], row["result_job_id"]) == ("failed", again["id"], first["job_id"])


def test_a_case_with_nothing_finished_is_not_assessed(api):
    up = api.platform.ingest(PE_BYTES, "a.exe")

    assessment = case(api, up["case_id"])["assessment"]

    assert (assessment["verdict"], assessment["highest_severity"], assessment["reasons"]) == (
        "not_assessed", None, [])
    assert case(api, new_case(api))["assessment"]["coverage"] == []


# ----------------------------------------------------------------------- reports

def generate(api, case_id, **body):
    response = api.client.post(f"/api/cases/{case_id}/reports", headers=api.analyst, json=body)
    assert response.status_code == 201, response.text
    return response.json()


def download(api, report_id, format):
    response = api.get(f"/api/reports/{report_id}/download?format={format}")
    assert response.status_code == 200, response.text
    return response


def test_a_report_holds_the_case_as_it_is_now(api):
    up = api.platform.ingest(PE_BYTES, "dropper.exe")
    jobs.run_pending()
    mine = up["case_id"]
    analysed(api, "traffic.pcap", case_id=mine, verdict="suspicious", highest_severity="medium",
             findings=[finding("net.nxdomain_burst", "medium", "Many failed lookups")],
             indicators=[domain("bad.example.com", "low")], warnings=["Some packets were skipped."],
             details={"limitations": ["TLS traffic is not decrypted or inspected."]})

    made = generate(api, mine, title="Incident 7 findings")
    body = api.get(f"/api/reports/{made['id']}").json()

    assert (made["case_id"], made["title"], made["verdict"], made["created_by"]) == (
        mine, "Incident 7 findings", "likely_malicious", "worker")
    content = body["content"]
    assert (content["title"], content["generated_by"], content["case"]["id"]) == (
        "Incident 7 findings", "worker", mine)
    assert content["assessment"]["verdict"] == "likely_malicious" and content["assessment"]["reasons"]
    evidence = {item["file_name"]: item for item in content["evidence"]}
    assert evidence["dropper.exe"]["sha256"] == up["sha256"] == hashlib.sha256(PE_BYTES).hexdigest()
    assert evidence["dropper.exe"]["md5"] == hashlib.md5(PE_BYTES).hexdigest()
    assert {(c["file_name"], c["module"], c["status"]) for c in content["coverage"]} == {
        ("dropper.exe", "static", "success"), ("dropper.exe", "dynamic", "not_run"),
        ("traffic.pcap", "network", "success")}
    assert any(f["key"] == "net.nxdomain_burst" and f["file_name"] == "traffic.pcap" for f in content["findings"])
    indicator = next(i for i in content["indicators"] if i["value"] == "bad.example.com")
    assert (indicator["type"], indicator["severity"], indicator["files"]) == ("domain", "low", ["traffic.pcap"])
    assert any(m["file_name"] == "dropper.exe" for m in content["yara_matches"])
    assert {"T1568.002"} < {t["technique_id"] for t in content["attack_techniques"]}
    assert "TLS traffic is not decrypted or inspected." in content["limitations"]
    assert {"file_name": "traffic.pcap", "module": "network", "warnings": ["Some packets were skipped."],
            "errors": []} in content["analysis_notes"]
    assert str(api.platform.root) not in str(content) and ".quarantine" not in str(content)


def test_a_report_does_not_change_after_it_is_made(api):
    mine = new_case(api)
    made = generate(api, mine)
    analysed(api, case_id=mine, verdict="suspicious")

    content = api.get(f"/api/reports/{made['id']}").json()["content"]

    assert content["assessment"]["verdict"] == "not_assessed" and content["evidence"] == []
    assert made["title"] == "Incident 7"                    # the case's title unless one is given


def test_the_downloads_are_attachments_that_cannot_run_anything(api):
    made = generate(api, new_case(api))

    for kind, media in (("json", "application/json"), ("html", "text/html")):
        response = download(api, made["id"], kind)
        headers = response.headers
        assert headers["content-type"].startswith(media)
        assert headers["content-disposition"] == f'attachment; filename="maltrace-report-{made["id"]}.{kind}"'
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["content-security-policy"].startswith("sandbox; default-src 'none'")
        assert headers["cache-control"] == "no-store"
    stored = download(api, made["id"], "json").content
    assert hashlib.sha256(stored).hexdigest() == made["content_sha256"]
    assert api.get(f"/api/reports/{made['id']}/download?format=pdf").status_code == 400
    assert api.get("/api/reports/nope/download?format=json").status_code == 404
    assert api.get("/api/reports/nope").status_code == 404


def test_the_html_report_escapes_text_and_defangs_indicators(api):
    mine = new_case(api, "<script>alert(1)</script>")
    analysed(api, case_id=mine, verdict="suspicious",
             findings=[finding("net.http_ip_literal", "low", '"><img src=x onerror=alert(2)>',
                               "Requests to http://93.184.216.34/a and evil.example.com \u202egnp.exe")],
             indicators=[{"type": "url", "value": "https://evil.example.com/p?a=<b>", "severity": "info",
                          "context": "HTTP request"},
                         {"type": "ipv4", "value": "93.184.216.34", "severity": "info", "context": "x"},
                         {"type": "email", "value": "who@evil.example.com", "severity": "info", "context": "x"}])

    page = download(api, generate(api, mine)["id"], "html").text

    for raw in ("<script", "<img", "<b>", "http://", "https://", "93.184.216.34", "evil.example.com", "\u202e",
                "<a ", "javascript:"):
        assert raw not in page, raw
    for shown in ("&lt;script&gt;", "hxxps://evil[.]example[.]com/p?a=&lt;b&gt;", "93[.]184[.]216[.]34",
                  "hxxp://93[.]184[.]216[.]34/a", "who[@]evil[.]example[.]com", "\\u202egnp"):
        assert shown in page, shown
    assert '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'' in page


def test_very_long_lists_are_cut_and_the_report_says_so(api, monkeypatch):
    monkeypatch.setitem(reports.LIMITS, "indicators", 3)
    monkeypatch.setitem(reports.LIMITS, "findings", 2)
    mine = new_case(api)
    analysed(api, case_id=mine, indicators=[domain(f"h{n}.example.com") for n in range(5)]
             + [domain("worst.example.com", "high")],
             findings=[finding("a"), finding("b", "critical"), finding("c")])

    content = api.get(f"/api/reports/{generate(api, mine)['id']}").json()["content"]

    assert len(content["indicators"]) == 3 and content["indicators"][0]["value"] == "worst.example.com"
    assert [f["key"] for f in content["findings"]][0] == "b"
    assert sorted(content["truncated"]) == ["Only 2 of 3 findings are included.",
                                            "Only 3 of 6 indicators are included."]


def test_reports_are_listed_audited_and_removed_with_their_case(api):
    mine, other = new_case(api), new_case(api, "Other")
    made = generate(api, mine)
    generate(api, other)

    body = api.get(f"/api/reports?case_id={mine}").json()
    download(api, made["id"], "html")

    assert (body["total"], body["items"][0]["id"]) == (1, made["id"]) and "content" not in body["items"][0]
    assert api.get("/api/reports").json()["total"] == 2
    assert [(e["actor_name"], e["object_id"]) for e in api.audit("report_generated")][-1] == ("worker", made["id"])
    (event,) = api.audit("report_downloaded")
    assert (event["object_id"], event["details"]) == (made["id"], {"format": "html"})
    assert api.client.delete(f"/api/cases/{mine}", headers=api.admin).status_code == 200
    assert api.get(f"/api/reports/{made['id']}").status_code == 404


def test_bad_report_requests_are_refused(api):
    assert api.client.post("/api/cases/nope/reports", headers=api.analyst, json={}).status_code == 404
    mine = new_case(api)
    for body in ({"title": ""}, {"title": "x" * 201}):
        response = api.client.post(f"/api/cases/{mine}/reports", headers=api.analyst, json=body)
        assert response.status_code == 422, body


def test_a_report_leaves_out_error_messages_that_can_quote_server_paths(api, monkeypatch):
    real = services.analyze_sample

    def with_error(file_path, name):
        report = real(file_path, name)
        report["errors"].append({"stage": "strings", "error_type": "PermissionError",
                                 "message": f"[Errno 13] Permission denied: '{file_path}'"})
        return report

    monkeypatch.setattr(services, "analyze_sample", with_error)
    up = api.platform.ingest(PE_BYTES, "a.exe")
    jobs.run_pending()

    content = api.get(f"/api/reports/{generate(api, up['case_id'])['id']}").json()["content"]

    (note,) = content["analysis_notes"]
    assert note["errors"] == ["strings: PermissionError"]
    assert ".quarantine" not in str(content)
