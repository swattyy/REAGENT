/*
 * Reagent — YARA Rules for SRL-2018 Case
 * Written for the SANS FIND EVIL! Hackathon 2026 from the case findings
 * Generated from memory forensics investigation of base-file.shieldbase.lan
 * Evidence: base-file-memory.img (SHA256: 4c192e5dc751350777be5ca3dec8bd264baaba73e08e98d759825983b5ce22fd)
 */

rule Metasploit_PowerShell_Stager {
    meta:
        description = "Metasploit PowerShell web delivery stager using RunAs32"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1059.001"
        severity = "critical"
    strings:
        $s1 = "start-job { param" ascii wide
        $s2 = "-RunAs32 -Argument" ascii wide
        $s3 = "IEX" ascii wide
        $s4 = "wait-job" ascii wide
    condition:
        3 of them
}

rule PowerShell_Download_Cradle {
    meta:
        description = "PowerShell download cradle with execution policy bypass"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1059.001, T1140"
        severity = "high"
    strings:
        $s1 = "downloadstring" ascii wide nocase
        $s2 = "-exec bypass" ascii wide nocase
        $s3 = "-EncodedCommand" ascii wide nocase
        $s4 = "-nop" ascii wide
        $s5 = "new-object net.webclient" ascii wide nocase
    condition:
        3 of them
}

rule Squirreldirectory_C2 {
    meta:
        description = "C2 domain indicator — squirreldirectory.com"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1071.001"
        severity = "critical"
    strings:
        $s1 = "squirreldirectory.com" ascii wide nocase
    condition:
        any of them
}

rule PowerView_Recon {
    meta:
        description = "PowerView reconnaissance tool functions"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1087, T1018, T1033"
        severity = "high"
    strings:
        $s1 = "Invoke-UserHunter" ascii wide
        $s2 = "Get-NetDomainController" ascii wide
        $s3 = "Get-NetComputer" ascii wide
        $s4 = "PowerView.UserSession" ascii wide
        $s5 = "Find-LocalAdminAccess" ascii wide
        $s6 = "Get-NetUser" ascii wide
        $s7 = "Get-NetGroup" ascii wide
    condition:
        2 of them
}

rule WMI_Lateral_Movement {
    meta:
        description = "WMI lateral movement with explicit credentials"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1047"
        severity = "critical"
    strings:
        $s1 = "wmic /node:" ascii wide nocase
        $s2 = "process call create" ascii wide nocase
        $s3 = "/password:" ascii wide nocase
        $s4 = "/user:" ascii wide nocase
    condition:
        2 of them
}

rule Meterpreter_Sysnative {
    meta:
        description = "Meterpreter 32-to-64 bit migration via sysnative"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1055"
        severity = "high"
    strings:
        $s1 = "sysnative\\rundll32" ascii wide nocase
        $s2 = "sysnative/rundll32" ascii wide nocase
        $s3 = "\\sysnative\\" ascii wide nocase
    condition:
        any of them
}

rule Plaintext_Credentials_Shieldbase {
    meta:
        description = "Plaintext domain credentials in commands (spsql account)"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1078"
        severity = "critical"
    strings:
        $user = "/user:shieldbase" ascii wide nocase
        $pass = "sq1@dm1n!" ascii wide
    condition:
        any of them
}

rule ShadowCopy_Enumeration {
    meta:
        description = "Remote Volume Shadow Copy enumeration (possible NTDS.dit targeting)"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1003.003"
        severity = "high"
    strings:
        $s1 = "Win32_ShadowCopy" ascii wide nocase
        $s2 = "ShadowCopy list" ascii wide nocase
        $s3 = "wmic" ascii wide nocase
    condition:
        ($s1 or $s2) and $s3
}

rule WinRM_Remote_Execution {
    meta:
        description = "WinRM provider host indicating remote PowerShell execution"
        author = "Reagent"
        case = "SRL-2018"
        mitre = "T1021.006"
        severity = "medium"
    strings:
        $s1 = "wsmprovhost.exe -Embedding" ascii wide
        $s2 = "wsmprovhost.exe" ascii wide
        $s3 = "-nop -exec bypass -EncodedCommand" ascii wide
    condition:
        ($s1 or $s2) and $s3
}
