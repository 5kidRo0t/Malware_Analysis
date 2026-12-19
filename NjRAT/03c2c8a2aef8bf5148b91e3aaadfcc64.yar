import "hash"

rule NjRAT_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "03c2c8a2aef8bf5148b91e3aaadfcc64.exe"
        malware_name = "NjRAT"
        md5 = "03c2c8a2aef8bf5148b91e3aaadfcc64"
        sha256 = "01e8c932c0109aa37be16551989edde24a3bb0a83720b13cb55db2c74d4b8316"
        sha512 = "9a9ab4223e8898090ee24c07a4250af579deee1b059f3b3d36d4ada8ce8c46e1c5a5ca6b3e8f5f3ad1dbc3248376cbfe6a221206c7eeccf57d531edc6130ca59"

    condition:
        filesize == 56320 and
        hash.sha256(0, filesize) == "01e8c932c0109aa37be16551989edde24a3bb0a83720b13cb55db2c74d4b8316"
}
