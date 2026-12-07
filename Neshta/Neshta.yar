import "hash"

rule Neshta_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "Neshta.exe"
        malware_name = "Neshta"
        md5 = "3232dda0c8c948eeafb8f2b82f4867d0"
        sha256 = "9602dccb00d5a14aad4cb3df5834f8af5f04330a7de7d61d2b559b1e1665fe57"
        sha512 = "cca59da1114e61990f97d3827576f57e53e134dcff4fff1f1affb74059cf27d03eda01c4cc8ddf3acf3b3d282cba62e946fd2200959815d33b09a8000c278cea"

    condition:
        filesize == 2729472 and
        hash.sha256(0, filesize) == "9602dccb00d5a14aad4cb3df5834f8af5f04330a7de7d61d2b559b1e1665fe57"
}
