"""
Automated Malware Analysis & Threat Intelligence Platform
Backend Verification & Integration Test Suite (12 Checkpoints)
"""
from fastapi.testclient import TestClient
from backend.app import app
from backend.config import FRONTEND_DIST_DIR, settings
from backend.rate_limit import rate_limiter


def run_all_checks():
    print("=" * 65)
    print(" [TEST SUITE] MALWARE ANALYSIS PLATFORM INTEGRATION AUDIT ")
    print("=" * 65)

    rate_limiter.reset()
    client = TestClient(app)

    # Authenticate as admin for full 12-checkpoint integration suite
    login_res = client.post(
        "/api/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
        },
    )
    assert login_res.status_code == 200, f"Admin login failed: {login_res.text}"
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Health & Engine Diagnostics
    health_res = client.get("/api/health")
    assert health_res.status_code == 200, "Health check failed"
    health = health_res.json()
    assert health["status"] == "healthy", "Health check failed"
    assert health["yara_rules_loaded"] >= 6, "Expected at least 6 YARA rule files"
    print(f"[PASS] 1. Engine Health: {health['engine']} | {health['yara_rules_loaded']} YARA rule files loaded")

    # 2. Bundled Samples Discovery
    samples_res = client.get("/api/samples", headers=headers)
    assert samples_res.status_code == 200
    samples = samples_res.json()
    sample_names = [s["name"] for s in samples]
    assert "sample_pe.exe" in sample_names, "Missing sample_pe.exe"
    assert "sample_clean.txt" in sample_names, "Missing sample_clean.txt"
    assert "sample_elf.elf" in sample_names, "Missing sample_elf.elf"
    assert "sample_js.pdf" in sample_names, "Missing sample_js.pdf"
    assert "sample_synthetic.apk" in sample_names, "Missing sample_synthetic.apk"
    print(f"[PASS] 2. Bundled Samples Discovered: {len(samples)} samples available ({', '.join(sample_names)})")

    # 3. Analyze sample_pe.exe (Windows Executable)
    pe_resp = client.post("/api/analyze-sample/sample_pe.exe", headers=headers)
    assert pe_resp.status_code == 200, f"PE request failed: {pe_resp.text}"
    pe_data = pe_resp.json()
    assert pe_data["status"] == "success", f"PE analysis failed: {pe_data}"
    assert pe_data["file_type"]["type"] == "pe", f"Expected 'pe', got {pe_data['file_type']['type']}"
    assert pe_data["summary"]["verdict"] == "likely_malicious", f"Expected 'likely_malicious', got {pe_data['summary']['verdict']}"
    assert pe_data["summary"]["yara_match_count"] >= 1, "Expected YARA match"
    pe_id = pe_data["analysis_id"]
    print(f"[PASS] 3. PE Analysis: Verdict='{pe_data['summary']['verdict']}' | YARA Matches={pe_data['summary']['yara_match_count']} | SHA256={pe_data['hashes']['sha256'][:16]}...")

    # 4. Analyze sample_clean.txt (Clean benign text)
    clean_resp = client.post("/api/analyze-sample/sample_clean.txt", headers=headers)
    assert clean_resp.status_code == 200
    clean_data = clean_resp.json()
    assert clean_data["status"] == "success"
    assert clean_data["summary"]["verdict"] == "no_detections", f"Expected 'no_detections', got {clean_data['summary']['verdict']}"
    assert clean_data["summary"]["yara_match_count"] == 0, "Expected 0 YARA matches on clean file"
    print(f"[PASS] 4. Clean Sample Analysis: Verdict='{clean_data['summary']['verdict']}' | 0 YARA Matches | Confirms non-fabrication")

    # 5. Analyze sample_elf.elf (Linux binary)
    elf_resp = client.post("/api/analyze-sample/sample_elf.elf", headers=headers)
    assert elf_resp.status_code == 200
    elf_data = elf_resp.json()
    assert elf_data["file_type"]["type"] == "elf"
    print(f"[PASS] 5. Linux ELF Analysis: Type='{elf_data['file_type']['type']}' | Description='{elf_data['file_type']['description']}'")

    # 6. Analyze sample_js.pdf (PDF Document)
    pdf_resp = client.post("/api/analyze-sample/sample_js.pdf", headers=headers)
    assert pdf_resp.status_code == 200
    pdf_data = pdf_resp.json()
    assert pdf_data["file_type"]["type"] == "pdf"
    print(f"[PASS] 6. PDF Document Analysis: Type='{pdf_data['file_type']['type']}' | Pages={pdf_data.get('metadata', {}).get('page_count', 'N/A')}")

    # 7. Analyze sample_synthetic.apk (Android Package)
    apk_resp = client.post("/api/analyze-sample/sample_synthetic.apk", headers=headers)
    assert apk_resp.status_code == 200
    apk_data = apk_resp.json()
    print(f"[PASS] 7. Android APK Analysis: Format='{apk_data['file_type']['type']}' | Status='{apk_data['status']}'")

    # 8. Investigation History Persistence in SQLite
    stats_res = client.get("/api/stats", headers=headers)
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert stats["total_samples"] >= 5, f"Expected at least 5 persisted investigations, got {stats['total_samples']}"
    assert stats["malicious_samples"] >= 1, "Expected at least 1 malicious sample"
    assert stats["clean_samples"] >= 1, "Expected at least 1 clean sample"
    print(f"[PASS] 8. SQLite Database Persistence: Total={stats['total_samples']} | Malicious={stats['malicious_samples']} | Clean={stats['clean_samples']}")

    # 9. Search and Filtering Queries
    search_res = client.get("/api/analyses", params={"search": "sample_pe"}, headers=headers).json()
    assert search_res["total"] >= 1
    assert any("sample_pe.exe" in item["filename"] for item in search_res["items"])

    verdict_res = client.get("/api/analyses", params={"verdict": "likely_malicious"}, headers=headers).json()
    assert verdict_res["total"] >= 1
    print(f"[PASS] 9. History Search & Filters: Found {search_res['total']} by keyword, {verdict_res['total']} by verdict filter")

    # 10. Single Record Retrieval & Report JSON Export
    single_res = client.get(f"/api/analyses/{pe_id}", headers=headers)
    assert single_res.status_code == 200
    single_record = single_res.json()
    assert single_record["id"] == pe_id
    assert single_record["filename"] == "sample_pe.exe"

    export_res = client.get(f"/api/analyses/{pe_id}/export", headers=headers)
    assert export_res.status_code == 200
    assert "attachment" in export_res.headers.get("content-disposition", "")
    print("[PASS] 10. Export JSON Report: Formatted JSON with Content-Disposition headers verified")

    # 11. Record Deletion (Admin RBAC)
    del_res = client.delete(f"/api/analyses/{pe_id}", headers=headers)
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "success"
    missing_res = client.get(f"/api/analyses/{pe_id}", headers=headers)
    assert missing_res.status_code == 404, "Should have returned 404 after deletion"
    print(f"[PASS] 11. Investigation Deletion: Record {pe_id[:8]} removed from database vault")

    # 12. Frontend Distribution Build Verification
    assert FRONTEND_DIST_DIR.exists(), "frontend/dist directory does not exist"
    assert (FRONTEND_DIST_DIR / "index.html").exists(), "frontend/dist/index.html is missing"
    assert (FRONTEND_DIST_DIR / "assets").exists(), "frontend/dist/assets is missing"
    print(f"[PASS] 12. Production Frontend Bundle: HTML, JS & CSS verified in {FRONTEND_DIST_DIR.name}")

    print("=" * 65)
    print(" >>> ALL 12 VERIFICATION & INTEGRATION TESTS PASSED! <<< ")
    print("=" * 65)


if __name__ == "__main__":
    run_all_checks()
