rule ELF_UPX_Packed
{
    meta:
        description = "ELF carries the UPX packer signature"
        severity = "low"
        category = "packer"
    strings:
        $upx = "UPX!" ascii
    condition:
        uint32(0) == 0x464C457F and $upx
}

rule ELF_Cryptominer_Strings
{
    meta:
        description = "ELF contains cryptocurrency mining pool or miner strings"
        severity = "medium"
        category = "cryptominer"
    strings:
        $s1 = "stratum+tcp://" ascii
        $s2 = "xmrig" ascii nocase
        $s3 = "cryptonight" ascii nocase
        $s4 = "randomx" ascii nocase
    condition:
        uint32(0) == 0x464C457F and any of them
}

rule ELF_Reverse_Shell_Indicators
{
    meta:
        description = "ELF references a shell, descriptor duplication and sockets (may flag legitimate network daemons)"
        severity = "medium"
        category = "backdoor"
    strings:
        $sh = "/bin/sh" ascii
        $dup = "dup2" ascii
        $con = "connect" ascii
    condition:
        uint32(0) == 0x464C457F and all of them
}

rule ELF_Persistence_Paths
{
    meta:
        description = "ELF references several Linux persistence or preload locations"
        severity = "medium"
        category = "persistence"
    strings:
        $c1 = "/etc/cron" ascii
        $c2 = "/etc/rc.local" ascii
        $c3 = "/etc/init.d/" ascii
        $c4 = "/etc/ld.so.preload" ascii
        $c5 = ".bashrc" ascii
    condition:
        uint32(0) == 0x464C457F and 2 of them
}