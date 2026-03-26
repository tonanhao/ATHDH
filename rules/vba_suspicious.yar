rule VBA_AutoExec_Shell {
    meta:
        description = "VBA macro with AutoOpen and Shell execution"
        severity = "HIGH"
        score = 30
    strings:
        $auto1 = "Sub AutoOpen" nocase
        $auto2 = "Sub Document_Open" nocase
        $auto3 = "Sub Workbook_Open" nocase
        $auto4 = "Sub Auto_Open" nocase
        $shell1 = "Shell(" nocase
        $shell2 = "WScript.Shell" nocase
        $shell3 = "CreateObject" nocase
    condition:
        (any of ($auto*)) and (any of ($shell*))
}

rule VBA_PowerShell_Execution {
    meta:
        description = "VBA macro executing PowerShell commands"
        severity = "HIGH"
        score = 35
    strings:
        $vba1 = "powershell" nocase
        $vba2 = ".Exec" nocase
        $vba3 = ".Run" nocase
        $vba4 = "cmd /c" nocase
    condition:
        2 of ($vba*)
}

rule VBA_Download_Execute {
    meta:
        description = "VBA macro with download/execute pattern"
        severity = "CRITICAL"
        score = 40
    strings:
        $dl1 = "XMLHTTP" nocase
        $dl2 = "Adodb.Stream" nocase
        $dl3 = "SaveToFile" nocase
        $dl4 = "DownloadString" nocase
        $dl5 = "DownloadFile" nocase
        $dl6 = "Msxml2.ServerXMLHTTP" nocase
    condition:
        2 of ($dl*)
}

rule VBA_Obfuscation_Chr {
    meta:
        description = "VBA obfuscation using Chr() encoding"
        severity = "MEDIUM"
        score = 20
    strings:
        $chr1 = "Chr(" nocase
        $chr2 = "ChrW(" nocase
        $concat = "&" nocase
    condition:
        $chr1 and $concat
}

rule VBA_Obfuscation_StringReverse {
    meta:
        description = "VBA obfuscation using StrReverse"
        severity = "MEDIUM"
        score = 20
    strings:
        $rev = "StrReverse" nocase
    condition:
        $rev
}

rule VBA_API_Call {
    meta:
        description = "VBA making Win32 API calls (potential process injection)"
        severity = "HIGH"
        score = 25
    strings:
        $api1 = "Declare" nocase
        $api2 = "CallWindowProc" nocase
        $api3 = "VirtualAlloc" nocase
        $api4 = "CreateRemoteThread" nocase
    condition:
        2 of ($api*)
}
