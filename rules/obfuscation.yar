rule Base64_Encoded_Content {
    meta:
        description = "Base64 encoded content detected (common obfuscation)"
        severity = "MEDIUM"
        score = 15
    strings:
        $b64 = /[A-Za-z0-9+\/]{40,}={0,2}/
    condition:
        $b64
}

rule Hex_Encoded_Content {
    meta:
        description = "Hexadecimal encoded content detected"
        severity = "LOW"
        score = 10
    strings:
        $hex = /[0-9A-Fa-f]{100,}/ wide
    condition:
        $hex
}

rule Double_Extension_File {
    meta:
        description = "Double extension file (common malware trick)"
        severity = "HIGH"
        score = 25
    strings:
        $dbl1 = ".pdf.exe" nocase
        $dbl2 = ".doc.exe" nocase
        $dbl3 = ".xls.exe" nocase
        $dbl4 = ".txt.js" nocase
        $dbl5 = ".jpg.exe" nocase
        $dbl6 = ".png.bat" nocase
    condition:
        any of ($dbl*)
}

rule Nested_ZIP {
    meta:
        description = "Nested ZIP archive inside document"
        severity = "MEDIUM"
        score = 20
    strings:
        $zip = { 50 4B 03 04 }
        $zip2 = { 50 4B 05 06 }
    condition:
        ($zip at 0) and ($zip2)
}

rule Macro_Inactive_Content {
    meta:
        description = "Text content suggesting disabled macro"
        severity = "LOW"
        score = 5
    strings:
        $m1 = "enable macros" nocase
        $m2 = "click to enable content" nocase
        $m3 = "security warning" nocase
    condition:
        any of ($m*)
}
