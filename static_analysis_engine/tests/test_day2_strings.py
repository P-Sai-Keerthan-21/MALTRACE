from analyzer import AnalysisConfig, analyze_file

CFG = AnalysisConfig(enable_yara=False)


def _values(block):
    return {item["value"] for item in block}


def test_text_iocs(samples):
    s = analyze_file(samples["text"], CFG)["strings"]
    iocs = s["iocs"]
    assert "http://example.com/gate.php" in _values(iocs["urls"])
    assert "203.0.113.45" in _values(iocs["ipv4"])
    assert "analyst@example.com" in _values(iocs["emails"])
    assert "example.com" in _values(iocs["domains"])
    assert any(v.startswith("HKEY_CURRENT_USER") for v in _values(iocs["registry_keys"]))
    assert any(v.endswith("payload_test.exe") for v in _values(iocs["windows_paths"]))
    assert "powershell" in _values(s["suspicious"]["commands"])


def test_utf16_strings(tmp_path):
    f = tmp_path / "wide.bin"
    f.write_bytes(b"\x01\x02" + "http://wide.example.com/x".encode("utf-16-le") + b"\x03\x04")
    s = analyze_file(f, CFG)["strings"]
    assert s["counts"]["utf16le"] >= 1
    assert "http://wide.example.com/x" in _values(s["iocs"]["urls"])


def test_min_length_respected(tmp_path):
    f = tmp_path / "short.bin"
    f.write_bytes(b"\x00abc\x00abcdefgh\x00")
    s = analyze_file(f, AnalysisConfig(enable_yara=False, min_string_length=5))["strings"]
    assert [i["value"] for i in s["ascii"]] == ["abcdefgh"]


def test_suspicious_apis_in_pe(samples):
    apis = analyze_file(samples["pe"], CFG)["strings"]["suspicious"]["apis"]
    assert {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"} <= _values(apis["process_injection"])


def test_returned_list_is_capped_but_counts_are_not(samples):
    s = analyze_file(samples["text"], AnalysisConfig(enable_yara=False, max_strings_returned=1))["strings"]
    assert len(s["ascii"]) == 1 and s["counts"]["ascii"] > 1


def test_apk_member_strings(samples):
    members = analyze_file(samples["apk"], CFG)["strings"]["apk_members"]
    assert "http://example.invalid/c2" in _values(members["classes.dex"]["iocs"]["urls"])
    assert members["AndroidManifest.xml"]["counts"]["utf16le"] > 0