rule Generic_PowerShell_Download_Cradle
{
    meta:
        description = "Text contains PowerShell with a download primitive and an execution or encoding primitive"
        severity = "medium"
        category = "script"
    strings:
        $ps = "powershell" ascii wide nocase
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = "IEX" ascii wide fullword
        $enc = "-EncodedCommand" ascii wide nocase
        $b64 = "FromBase64String" ascii wide nocase
    condition:
        $ps and 1 of ($dl*) and (1 of ($ex*) or $enc or $b64)
}

rule Generic_Embedded_DOS_Stub
{
    meta:
        description = "File that is not itself a PE contains an embedded PE DOS stub (possible dropped payload)"
        severity = "medium"
        category = "embedded_payload"
    strings:
        $dos = "This program cannot be run in DOS mode" ascii
    condition:
        $dos and uint16(0) != 0x5A4D
}

rule Generic_Base64_Encoded_PE
{
    meta:
        description = "Base64 text that decodes to a PE header (MZ)"
        severity = "medium"
        category = "embedded_payload"
    strings:
        $b64 = "TVqQAAMAAAAEAAAA" ascii wide
    condition:
        $b64
}