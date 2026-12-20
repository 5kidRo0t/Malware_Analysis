import "hash"

rule LucidRook_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "wmiprvse.exe"
        malware_name = "LucidRook"
        md5 = "58a77ffa73b5510ed0e931cef1b1db37"
        sha256 = "1aed24b5a7c07b2483504bc67756cec252c5631be490a053b2881e7f587868ef"
        sha512 = "2ca949f10005a6c0303c5cbd8d32119ceac36a892203603c690ef540c5d9410a8da81a8519b7d8b46c53ae25cbbbbf20d8a6a6baff20d5fe77d3f3ccdef4f0f9"

    condition:
        filesize == 6502400 and
        hash.sha256(0, filesize) == "1aed24b5a7c07b2483504bc67756cec252c5631be490a053b2881e7f587868ef"
}
