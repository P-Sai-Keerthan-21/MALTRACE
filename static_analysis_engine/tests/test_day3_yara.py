import json

from analyzer import AnalysisConfig, analyze_file

CFG = AnalysisConfig(enable_strings=False)


def _rules(result):
    return {m["rule"] for m in result["yara"]["matches"]}


def test_rules_compile_and_clean_file_is_quiet(samples):
    y = analyze_file(samples["clean"], CFG)["yara"]
    assert y["load_errors"] == [], y["load_errors"]
    assert y["rule_count"] >= 20
    assert y["match_count"] == 0


def test_text_sample(samples):
    assert {"Static_Engine_Test_Marker", "Generic_PowerShell_Download_Cradle"} <= _rules(analyze_file(samples["text"], CFG))


def test_pe_sample(samples):
    result = analyze_file(samples["pe"], CFG)
    injection = [m for m in result["yara"]["matches"] if m["rule"] == "PE_Process_Injection_APIs"]
    assert injection and injection[0]["severity"] == "high" and injection[0]["string_hits"]


def test_elf_sample(samples):
    assert {"ELF_Cryptominer_Strings", "ELF_Persistence_Paths"} <= _rules(analyze_file(samples["elf"], CFG))


def test_pdf_sample(samples):
    assert "PDF_JavaScript_Auto_Action" in _rules(analyze_file(samples["pdf"], CFG))


def test_apk_members_are_scanned(samples):
    matches = analyze_file(samples["apk"], CFG)["yara"]["matches"]
    pairs = {(m["rule"], m["target"]) for m in matches}
    assert ("Android_SMS_Permissions", "AndroidManifest.xml") in pairs
    assert ("Android_Dex_SMS_Sending", "classes.dex") in pairs


def test_match_schema_is_json_safe(samples):
    result = analyze_file(samples["pe"], CFG)
    for m in result["yara"]["matches"]:
        assert {"rule", "namespace", "tags", "severity", "description", "target", "string_hits"} <= m.keys()
    json.dumps(result)


def test_missing_rules_dir_degrades_gracefully(samples, tmp_path):
    result = analyze_file(samples["pe"], AnalysisConfig(enable_strings=False, yara_rules_dir=tmp_path / "nope"))
    assert result["status"] == "partial"
    assert result["errors"][0]["stage"] == "yara"
    assert result["hashes"]["sha256"]