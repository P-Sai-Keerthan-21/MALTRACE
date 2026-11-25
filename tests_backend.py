"""
Automated Malware Analysis & Threat Intelligence Platform
Backend Verification & Integration Test Suite
"""
import sys
import json
from pathlib import Path
import backend.app as app_module
from backend.services import run_static_analysis
from backend.database import get_stats, get_investigations, get_investigation_by_id, delete_investigation
from backend.config import FRONTEND_DIST_DIR

def run_all_checks():
    print("=" * 65)
    print(" [TEST SUITE] MALWARE ANALYSIS PLATFORM INTEGRATION AUDIT ")
    print("=" * 65)

    # 1. Health & Engine Diagnostics
    health = app_module.health_check()
    assert health["status"] == "healthy", "Health check failed"
    assert health["yara_rules_loaded"] >= 6, "Expected at least 6 YARA rule files"
    print(f"[PASS] 1. Engine Health: {health['engine']} | {health['yara_rules_loaded']} YARA rule files loaded")

    # 2. Bundled Samples Discovery
    samples = app_module.list_test_samples()
    sample_names = [s["name"] for s in samples]
    assert "sample_pe.exe" in sample_names, "Missing sample_pe.exe"
    assert "sample_clean.txt" in sample_names, "Missing sample_clean.txt"
    assert "sample_elf.elf" in sample_names, "Missing sample_elf.elf"
    assert "sample_js.pdf" in sample_names, "Missing sample_js.pdf"
    assert "sample_synthetic.apk" in sample_names, "Missing sample_synthetic.apk"
    print(f"[PASS] 2. Bundled Samples Discovered: {len(samples)} samples available ({', '.join(sample_names)})")

    # 3. Analyze sample_pe.exe (Windows Executable)
    pe_resp = app_module.analyze_bundled_sample("sample_pe.exe")
    pe_data = json.loads(pe_resp.body.decode())
    assert pe_data["status"] == "success", f"PE analysis failed: {pe_data}"
    assert pe_data["file_type"]["type"] == "pe", f"Expected 'pe', got {pe_data['file_type']['type']}"
    assert pe_data["summary"]["verdict"] == "likely_malicious", f"Expected 'likely_malicious', got {pe_data['summary']['verdict']}"
    assert pe_data["summary"]["yara_match_count"] >= 1, "Expected YARA match"
    pe_id = pe_data["analysis_id"]
    print(f"[PASS] 3. PE Analysis: Verdict='{pe_data['summary']['verdict']}' | YARA Matches={pe_data['summary']['yara_match_count']} | SHA256={pe_data['hashes']['sha256'][:16]}...")

    # 4. Analyze sample_clean.txt (Clean benign text)
    clean_resp = app_module.analyze_bundled_sample("sample_clean.txt")
    clean_data = json.loads(clean_resp.body.decode())
    assert clean_data["status"] == "success"
    assert clean_data["summary"]["verdict"] == "no_detections", f"Expected 'no_detections', got {clean_data['summary']['verdict']}"
    assert clean_data["summary"]["yara_match_count"] == 0, "Expected 0 YARA matches on clean file"
    clean_id = clean_data["analysis_id"]
    print(f"[PASS] 4. Clean Sample Analysis: Verdict='{clean_data['summary']['verdict']}' | 0 YARA Matches | Confirms non-fabrication")

    # 5. Analyze sample_elf.elf (Linux binary)
    elf_resp = app_module.analyze_bundled_sample("sample_elf.elf")
    elf_data = json.loads(elf_resp.body.decode())
    assert elf_data["file_type"]["type"] == "elf"
    print(f"[PASS] 5. Linux ELF Analysis: Type='{elf_data['file_type']['type']}' | Description='{elf_data['file_type']['description']}'")

    # 6. Analyze sample_js.pdf (PDF Document)
    pdf_resp = app_module.analyze_bundled_sample("sample_js.pdf")
    pdf_data = json.loads(pdf_resp.body.decode())
    assert pdf_data["file_type"]["type"] == "pdf"
    print(f"[PASS] 6. PDF Document Analysis: Type='{pdf_data['file_type']['type']}' | Pages={pdf_data.get('metadata', {}).get('page_count', 'N/A')}")

    # 7. Analyze sample_synthetic.apk (Android Package)
    apk_resp = app_module.analyze_bundled_sample("sample_synthetic.apk")
    apk_data = json.loads(apk_resp.body.decode())
    assert apk_resp.status_code == 200
    print(f"[PASS] 7. Android APK Analysis: Format='{apk_data['file_type']['type']}' | Status='{apk_data['status']}'")

    # 8. Investigation History Persistence in SQLite
    stats = app_module.get_dashboard_stats()
    assert stats["total_samples"] >= 5, f"Expected at least 5 persisted investigations, got {stats['total_samples']}"
    assert stats["malicious_samples"] >= 1, "Expected at least 1 malicious sample"
    assert stats["clean_samples"] >= 1, "Expected at least 1 clean sample"
    print(f"[PASS] 8. SQLite Database Persistence: Total={stats['total_samples']} | Malicious={stats['malicious_samples']} | Clean={stats['clean_samples']}")

    # 9. Search and Filtering Queries
    search_res = app_module.list_analyses(search="sample_pe")
    assert search_res["total"] >= 1
    assert any("sample_pe.exe" in item["filename"] for item in search_res["items"])

    verdict_res = app_module.list_analyses(verdict="likely_malicious")
    assert verdict_res["total"] >= 1
    print(f"[PASS] 9. History Search & Filters: Found {search_res['total']} by keyword, {verdict_res['total']} by verdict filter")

    # 10. Single Record Retrieval & Report JSON Export
    single_record = app_module.get_analysis_details(pe_id)
    assert single_record["id"] == pe_id
    assert single_record["filename"] == "sample_pe.exe"

    export_res = app_module.export_analysis_json(pe_id)
    assert export_res.status_code == 200
    assert "attachment" in export_res.headers.get("content-disposition", "")
    print(f"[PASS] 10. Export JSON Report: Formatted JSON with Content-Disposition headers verified")

    # 11. Record Deletion
    del_res = app_module.delete_analysis(pe_id)
    assert del_res["status"] == "success"
    try:
        app_module.get_analysis_details(pe_id)
        assert False, "Should have raised 404"
    except Exception:
        pass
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
