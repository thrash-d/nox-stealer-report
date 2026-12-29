/*
   NOX stealer and the bot that installs it, seen December 28, 2026.
   NOX_Shared_Loader is the rule for files on disk. The other two need an
   unpacked file or a memory scan, because the loader keeps its program
   encrypted on disk.
*/

rule NOX_Shared_Loader
{
    meta:
        description = "Loader that decrypts NOX or its bot from the end of its own file"
        author = "Thrash'd"
        date = "2026-12-29"
        nox_sha256 = "1f91e664babc597fdb365df4ebe3b0d888d59ca877d41fc79d391b76639d85d0"
        bot_sha256 = "c3b5e5bbf1d845649f7d71cc053ea844167c002d0395cc3a3b4e24f19972c0b3"
        confidence = "high"
    strings:
        $loop = { 0F 10 14 0B 0F 57 D0 0F 10 5C 0B 10 0F 57 D9 0F 11 14 0B 0F 11 5C 0B 10 48 83 C1 20 48 39 C8 75 }
        $s1 = "no payload overlay" ascii
        $s2 = "payload too small" ascii
        $s3 = "bad self header" ascii
        $s4 = "self too small" ascii
        $s5 = "section out of bounds" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        (4 of ($s*) or ($loop and 2 of ($s*)))
}

rule NOX_Stealer_Unpacked
{
    meta:
        description = "NOX stealer after decryption: report heading, upload headers, and temporary names"
        author = "Thrash'd"
        date = "2026-12-29"
        sha256 = "b65b982ebed1cbc5193ca1ee4f173c81902edd7e204d1d59d8f80afb71cfa1ab"
        confidence = "high"
    strings:
        $report = "NOX NOX NOX\r\n\r\nLOG #1" ascii
        $folder = "~DF3C9A71.tmp" ascii wide
        $h1 = "X-Delivery-Key" ascii
        $h2 = "X-Part-Final" ascii
        $h3 = "X-Report-Name" ascii
        $n1 = ".grabber-part" ascii
        $n2 = "~grabber-" ascii
        $n3 = "path outside staging" ascii
    condition:
        $report or (2 of ($h*) and ($folder or any of ($n*))) or
        ($folder and 2 of ($n*))
}

rule NOX_Bot_Unpacked
{
    meta:
        description = "Bot that downloads NOX, after decryption: order names, server paths, and errors"
        author = "Thrash'd"
        date = "2026-12-29"
        sha256 = "ecce17b06846b9856ad35f0afc3ada427938d2fcd0e23934075b3f0e57949b1f"
        confidence = "high"
    strings:
        $e1 = "build sha256 mismatch" ascii
        $e2 = "build is empty" ascii
        $o1 = "run_buildexecshotrestart" ascii
        $p1 = "/b/hello" ascii
        $p2 = "/b/poll" ascii
        $p3 = "/b/build/" ascii
        $t1 = "RuntimeService-" ascii wide
    condition:
        $o1 or (all of ($e*) and any of ($p*, $t1)) or (2 of ($p*) and $t1)
}
