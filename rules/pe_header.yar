rule Embedded_PE_Executable {
    meta:
        description = "PE executable embedded in document (MZ + PE signature)"
        severity = "CRITICAL"
        score = 50
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and for any i in (0x3C..0x200) : ($pe at i)
}

rule Embedded_DLL {
    meta:
        description = "DLL file embedded in document"
        severity = "HIGH"
        score = 40
    strings:
        $dll1 = "This program cannot be run in DOS mode" nocase
        $dll2 = ".dll" nocase
    condition:
        $dll1 and $dll2
}

rule Embedded_EXE_Fragment {
    meta:
        description = "EXE/DLL content detected in embedded object"
        severity = "CRITICAL"
        score = 45
    strings:
        $exe1 = "RegCloseKey" nocase
        $exe2 = "GetSystemDirectory" nocase
        $exe3 = "WinExec" nocase
        $exe4 = "ShellExecute" nocase
    condition:
        2 of ($exe*)
}
