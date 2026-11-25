rule Static_Engine_Test_Marker
{
    meta:
        description = "Harmless marker string used to verify the YARA pipeline end to end"
        severity = "info"
        category = "self_test"
    strings:
        $marker = "STATIC_ENGINE_TEST_MARKER_7F3A9C" ascii wide
    condition:
        $marker
}

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (industry-standard harmless test string)"
        severity = "high"
        category = "av_test_file"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" ascii
    condition:
        $eicar and filesize < 1KB
}