import "hash"

rule SalatStealer_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "SalatStealer.exe"
        malware_name = "SalatStealer"
        md5 = "1f12a9f767579d58e8f6be6e2332531b"
        sha256 = "acc19391558947847aa23235f495a9ac0fbc1203cf81e4ee14332314f50883a2"
        sha512 = "44d3dcd3d404378714091fd4bc229bd3f1f21217d78f470d84f87b91da9f75e3c3b843d66e88f932480716f96fcc8765193020953982e7343ee184ecb60f70c7"

    condition:
        filesize == 6496256 and
        hash.sha256(0, filesize) == "acc19391558947847aa23235f495a9ac0fbc1203cf81e4ee14332314f50883a2"
}
