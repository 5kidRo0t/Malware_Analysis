import "hash"

rule PureRAT_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "PureRAT.exe"
        malware_name = "PureRAT"
        md5 = "5335e33268a9afe73d3b98965f95212f"
        sha256 = "b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a"
        sha512 = "3479dd1a5bd99b38952dc448d209ab675fbbad786c1b2016bbee5059979c0e969e4857138d6c1164becf6927be3cbd9dfba227f1638bbabcd0b4466fb8035543"

    condition:
        filesize == 372224 and
        hash.sha256(0, filesize) == "b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a"
}
