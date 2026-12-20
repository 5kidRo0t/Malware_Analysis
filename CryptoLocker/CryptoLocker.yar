import "hash"

rule CryptoLocker_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "CryptoLocker.exe"
        malware_name = "CryptoLocker"
        md5 = "04fb36199787f2e3e2135611a38321eb"
        sha256 = "d765e722e295969c0a5c2d90f549db8b89ab617900bf4698db41c7cdad993bb9"
        sha512 = "533d6603f6e2a77bd1b2c6591a135c4717753d53317c1be06e43774e896d9543bcd0ea6904a0688aa84b2d8424641d68994b1e7dc4aa46d66c36feecb6145444"

    condition:
        filesize == 346112 and
        hash.sha256(0, filesize) == "d765e722e295969c0a5c2d90f549db8b89ab617900bf4698db41c7cdad993bb9"
}
