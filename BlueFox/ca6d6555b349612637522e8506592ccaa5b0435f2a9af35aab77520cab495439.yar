import "hash"

rule BlueFox_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439.exe"
        malware_name = "BlueFox"
        md5 = "3ba988f1d4512bec1c0db495af323c2f"
        sha256 = "ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439"
        sha512 = "bae57cf2cf55d55184e962d9faa650c40559fb91e3081144438ccb16e934a0397aaefa783ce7dd4788b6814874b0ec816f106282246a94e8c54535a3bba8db25"

    condition:
        filesize == 345704 and
        hash.sha256(0, filesize) == "ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439"
}
