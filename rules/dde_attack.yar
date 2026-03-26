rule DDE_Command_Injection {
    meta:
        description = "DDE field code with command execution"
        severity = "CRITICAL"
        score = 40
    strings:
        $dde1 = "DDEAUTO" nocase
        $dde2 = "DDE " nocase
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $cmd3 = "mshta" nocase
        $cmd4 = "rundll32" nocase
    condition:
        (any of ($dde*)) and (any of ($cmd*))
}

rule DDE_Excel_Link {
    meta:
        description = "DDE link to external Excel spreadsheet"
        severity = "MEDIUM"
        score = 20
    strings:
        $dde = "DDE" nocase
        $xls = ".xls" nocase
        $xlsx = ".xlsx" nocase
    condition:
        $dde and (any of ($xls*))
}

rule INCLUDE_Field_External {
    meta:
        description = "INCLUDE field pointing to external resource"
        severity = "HIGH"
        score = 25
    strings:
        $inc = "INCLUDE" nocase
        $ext = "http://" nocase
        $ext2 = "https://" nocase
    condition:
        $inc and (any of ($ext*))
}

rule LINK_Field {
    meta:
        description = "LINK field detected (potential remote resource)"
        severity = "MEDIUM"
        score = 15
    strings:
        $link = "LINK " nocase
        $ftp = "ftp://" nocase
    condition:
        $link and $ftp
}
