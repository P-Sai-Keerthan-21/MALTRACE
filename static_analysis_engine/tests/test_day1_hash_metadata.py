import hashlib
import shutil

import pytest

from analyzer import AnalysisConfig, analyze_file
from analyzer.exceptions import FileTooLargeError, ValidationError
from analyzer.hashing import compute_hashes
from analyzer.validators import validate_input_file

LIGHT = AnalysisConfig(enable_strings=False, enable_yara=False)


def test_known_hash_vectors(tmp_path):
    f = tmp_path / "abc.bin"
    f.write_bytes(b"abc")
    h = compute_hashes(f)
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert h["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert h["sha1"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert h["bytes_hashed"] == 3


def test_chunked_hash_matches_hashlib(tmp_path):
    data = bytes(range(256)) * 5000
    f = tmp_path / "big.bin"
    f.write_bytes(data)
    assert compute_hashes(f, chunk_size=4096)["sha256"] == hashlib.sha256(data).hexdigest()


def test_validation_rejections(tmp_path):
    with pytest.raises(ValidationError):
        validate_input_file(tmp_path / "missing.bin", 1000)
    with pytest.raises(ValidationError):
        validate_input_file(tmp_path, 1000)
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    with pytest.raises(ValidationError):
        validate_input_file(empty, 1000)
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 2000)
    with pytest.raises(FileTooLargeError):
        validate_input_file(big, 1000)


@pytest.mark.parametrize("key,expected", [("pe", "pe"), ("elf", "elf"), ("pdf", "pdf"),
                                          ("apk", "apk"), ("text", "unknown")])
def test_file_type_detection(samples, key, expected):
    assert analyze_file(samples[key], LIGHT)["file_type"]["type"] == expected


def test_extension_mismatch_detected(samples, tmp_path):
    fake = tmp_path / "invoice.pdf"
    shutil.copy(samples["pe"], fake)
    ft = analyze_file(fake, LIGHT)["file_type"]
    assert ft["type"] == "pe" and ft["extension_mismatch"] is True


def test_file_info(samples):
    info = analyze_file(samples["pe"], LIGHT)["file_info"]
    assert info["size_bytes"] == 1024
    assert 0.0 <= info["entropy"] <= 8.0


def test_pe_metadata(samples):
    m = analyze_file(samples["pe"], LIGHT)["metadata"]
    assert m["format"] == "pe" and m["machine"] == "x86" and m["file_kind"] == "exe"
    assert m["section_count"] == 1 and m["sections"][0]["name"] == ".text"
    assert m["entry_point_section"] == ".text"


def test_elf_metadata(samples):
    m = analyze_file(samples["elf"], LIGHT)["metadata"]
    assert m["class"] == "ELF64" and m["machine"] == "EM_X86_64"


def test_pdf_metadata(samples):
    m = analyze_file(samples["pdf"], LIGHT)["metadata"]
    assert m["page_count"] == 1 and m["has_open_action"] is True
    assert "/JavaScript" in m["keyword_counts"]
    assert m["document_info"]["Title"] == "Static Engine Test"
    assert "http://example.com/pdf-test" in m["uris"]


def test_apk_metadata(samples):
    m = analyze_file(samples["apk"], LIGHT)["metadata"]
    assert "android.permission.SEND_SMS" in m["permissions"]
    assert len(m["dex_files"]) == 1 and m["dex_files"][0]["valid_dex_magic"] is True
    assert m["native_libraries"]["abis"] == ["arm64-v8a"]