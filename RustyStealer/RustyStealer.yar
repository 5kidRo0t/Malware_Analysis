import "hash"

rule RustyStealer_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "RustyStealer.exe"
        malware_name = "RustyStealer"
        md5 = "56018c37d452ed87ace0a7254749eabf"
        sha256 = "4ad98b7dc1fae5b690feff1fb69ca9f19bd4006fa7f44111535cf52f6a881b67"
        sha512 = "b39b4827ba2bf7dae12d0a0fe8395aaa0067f1356f9384ada8e1cd94d04a0c7fd58527cd5afb3c040c98be829b0d2d184c3917a2879646f805901f4c59d6cf4e"

    condition:
        filesize == 6494720 and
        hash.sha256(0, filesize) == "4ad98b7dc1fae5b690feff1fb69ca9f19bd4006fa7f44111535cf52f6a881b67"
}
