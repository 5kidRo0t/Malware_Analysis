import "hash"

rule saitama_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "saitama.exe"
        malware_name = "saitama"
        md5 = "79c7219ba38c5a1971a32b50e14d4a13"
        sha256 = "e0872958b8d3824089e5e1cfab03d9d98d22b9bcb294463818d721380075a52d"
        sha512 = "773275dca2f5337c5b0713a8e137e1ca59d7739cc364a77873d9c742e126334248d4d9b10f002a695373dbadcb863be1615fa8afa6d3bf961cf51d44c5e1c043"

    condition:
        filesize == 32768 and
        hash.sha256(0, filesize) == "e0872958b8d3824089e5e1cfab03d9d98d22b9bcb294463818d721380075a52d"
}
