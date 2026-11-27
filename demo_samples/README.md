# Demo Samples for Testing Detections & Performance

All files in this folder are **100% harmless, synthetic test artifacts** created for demonstrating and verifying the PS-02 Static Analysis Platform.

| File | Purpose | Expected Result |
| :--- | :--- | :--- |
| `01_clean_benign_notes.txt` | Zero-false-positive verification | `no_detections` (0 YARA matches) |
| `02_suspicious_script_iocs.ps1` | Script YARA detection + Network IOCs | `suspicious` (`Generic_PowerShell_Download_Cradle`, URLs, IPv4, Registry) |
| `03_embedded_pe_marker.txt` | Base64 PE & test marker YARA rules | `suspicious` (`Generic_Base64_Encoded_PE`, `Static_Engine_Test_Marker`) |
| `04_large_strings_perf_test.txt` | Phase 2 Strings Explorer pagination & search | 1,500+ strings paginated at 100 rows/page |
| `05_extension_mismatch_test.jpg` | Magic-byte vs extension mismatch check | `extension_mismatch: true` + `Static_Engine_Test_Marker` |

> **Tip:** Drag and drop any of these files into the **Static Analysis** upload box at `http://127.0.0.1:8000`.
