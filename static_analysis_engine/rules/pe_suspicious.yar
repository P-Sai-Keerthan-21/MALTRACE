import "pe"
import "math"

rule PE_Process_Injection_APIs
{
    meta:
        description = "PE references several APIs commonly chained for remote process injection"
        severity = "high"
        category = "injection"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "SetThreadContext" ascii
        $a6 = "QueueUserAPC" ascii
        $a7 = "NtCreateThreadEx" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of ($a*)
}

rule PE_Keylogging_APIs
{
    meta:
        description = "PE combines keyboard hooking, key-state polling and foreground-window APIs"
        severity = "medium"
        category = "keylogging"
    strings:
        $h = "SetWindowsHookEx" ascii
        $k = "GetAsyncKeyState" ascii
        $w = "GetForegroundWindow" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule PE_Anti_Debug_APIs
{
    meta:
        description = "PE references multiple anti-debugging APIs (legitimate software may too)"
        severity = "low"
        category = "anti_analysis"
    strings:
        $d1 = "IsDebuggerPresent" ascii
        $d2 = "CheckRemoteDebuggerPresent" ascii
        $d3 = "NtQueryInformationProcess" ascii
        $d4 = "NtSetInformationThread" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule PE_Downloader_Execute_APIs
{
    meta:
        description = "PE references a URL download API together with a process execution API"
        severity = "medium"
        category = "downloader"
    strings:
        $d = "URLDownloadToFile" ascii
        $e1 = "ShellExecute" ascii
        $e2 = "WinExec" ascii
        $e3 = "CreateProcess" ascii
    condition:
        uint16(0) == 0x5A4D and $d and 1 of ($e*)
}

rule PE_UPX_Packed
{
    meta:
        description = "PE carries UPX packer section names or signature"
        severity = "low"
        category = "packer"
    strings:
        $s0 = "UPX0" ascii
        $s1 = "UPX1" ascii
        $s2 = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule PE_High_Entropy_Section
{
    meta:
        description = "PE has a large non-resource section with entropy above 7.2 (packed or encrypted)"
        severity = "low"
        category = "packer"
    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].raw_data_size > 4096 and
            pe.sections[i].name != ".rsrc" and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) > 7.2
        )
}