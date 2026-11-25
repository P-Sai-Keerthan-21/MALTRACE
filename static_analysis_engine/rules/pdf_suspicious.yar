rule PDF_JavaScript_Auto_Action
{
    meta:
        description = "PDF contains JavaScript together with an automatic action (/OpenAction or /AA)"
        severity = "high"
        category = "pdf_exploit_vector"
    strings:
        $hdr = "%PDF-" ascii
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii fullword
        $auto1 = "/OpenAction" ascii
        $auto2 = "/AA" ascii fullword
    condition:
        $hdr in (0..1024) and ($js1 or $js2) and ($auto1 or $auto2)
}

rule PDF_Launch_Action
{
    meta:
        description = "PDF contains a /Launch action that can start external programs"
        severity = "high"
        category = "pdf_exploit_vector"
    strings:
        $hdr = "%PDF-" ascii
        $launch = "/Launch" ascii fullword
    condition:
        $hdr in (0..1024) and $launch
}

rule PDF_Embedded_File
{
    meta:
        description = "PDF embeds a file attachment"
        severity = "low"
        category = "pdf_dropper_vector"
    strings:
        $hdr = "%PDF-" ascii
        $emb = "/EmbeddedFile" ascii
    condition:
        $hdr in (0..1024) and $emb
}