import "hash"

rule NeedleHDRAT_malware
{
    meta:
        author = "5kidRo0t"
        description = "Exact malware sample identification"
        filename = "AdobeUpdate.exe"
        malware_name = "NeedleHDRAT"
        md5 = "552ffded2778aa9fadfd6e42d57aa97c"
        sha256 = "fd432a4344d1e93d293ef2fcb6fafce280b2327909372a5197633b64d4e5efd7"
        sha512 = "8ef41b586fd18b5aad145cb3f16f1ffc5dd5620aeb942690e838d8e858e1080a3c451fd1b50b7e7864d371c39e09af9ce59a55b9814fd7a38271e5e5c13bcd86"

    condition:
        filesize == 15725296 and
        hash.sha256(0, filesize) == "fd432a4344d1e93d293ef2fcb6fafce280b2327909372a5197633b64d4e5efd7"
}
