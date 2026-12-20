import "hash"

rule Worm_Ramnit_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "jwmio.exe"
        malware_name = "Worm_Ramnit"
        md5 = "19e8957ba7d700b5672f95c15c335c2c"
        sha256 = "adba8bf5065c5bbe5ff52c8f650218b1a1307493787fc874a5c049f518548042"
        sha512 = "78cb2e058c6e7a3fb765eecad888d00484564918a923aa64de8c35e9d74f66f0e77b609ef223dd49374d2899dfde0b8fb6974215f86824357aa22526bbbe2bc6"

    condition:
        filesize == 2142720 and
        hash.sha256(0, filesize) == "adba8bf5065c5bbe5ff52c8f650218b1a1307493787fc874a5c049f518548042"
}
