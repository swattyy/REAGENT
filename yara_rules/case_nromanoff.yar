/*
 * Reagent — YARA Rules for nromanoff Win7 Investigation
 * Written for the SANS FIND EVIL! Hackathon 2026 from the case findings
 * Generated from memory forensics investigation of win7-32-nromanoff
 * Evidence: win7-32-nromanoff-memory-raw.001
 */

rule Spinlock_PyInstaller_Backdoor {
    meta:
        description = "PyInstaller-compiled Python backdoor spinlock.exe with .pkg payload"
        author = "Reagent"
        case = "nromanoff-win7"
        mitre = "T1059.006, T1027.002"
        severity = "critical"
        date = "2026-04-04"
    strings:
        $name = "spinlock.exe" ascii wide nocase
        $build1 = "spinlock\\build\\pyi.win32\\spinlock" ascii wide
        $build2 = "outPYZ1.pyz" ascii wide
        $pyinst1 = "PyInstaller" ascii wide
        $pyinst2 = "pyi_rth" ascii wide
        $pyinst3 = "_MEIPASS" ascii wide
    condition:
        ($name and any of ($build*)) or
        ($name and any of ($pyinst*)) or
        (all of ($build*))
}

rule Spinlock_C2_SSL_Cert {
    meta:
        description = "Self-signed SSL certificate for C2 server 199.73.28.114 with garbage org fields"
        author = "Reagent"
        case = "nromanoff-win7"
        mitre = "T1573.002, T1071.001"
        severity = "critical"
        date = "2026-04-04"
    strings:
        $ip = "199.73.28.114" ascii wide
        $garbage_org = "tZOeUzBRlwqiaZksfISx" ascii wide
    condition:
        any of them
}

rule Fake_Svchost_Wrong_Path {
    meta:
        description = "Fake svchost.exe running from illegitimate path under dllhost subdirectory"
        author = "Reagent"
        case = "nromanoff-win7"
        mitre = "T1036.004, T1036.005"
        severity = "critical"
        date = "2026-04-04"
    strings:
        $path1 = "\\windows\\system32\\dllhost\\svchost.exe" ascii wide nocase
        $path2 = "system32\\dllhost\\svchost" ascii wide nocase
        $path3 = "dllhost\\svchost.exe" ascii wide nocase
    condition:
        any of them
}

rule Dropper_A_Exe {
    meta:
        description = "Generic dropper a.exe — suspiciously named single-letter executable"
        author = "Reagent"
        case = "nromanoff-win7"
        mitre = "T1204.002, T1036"
        severity = "high"
        date = "2026-04-04"
    strings:
        // Backslash-anchored so names that merely end in "a.exe"
        // (java.exe, mshta.exe) do not match.
        $path1 = "\\a.exe" ascii wide nocase
    condition:
        $path1
}

rule Coreflood_RAT {
    meta:
        description = "Coreflood RAT — banking trojan / backdoor with remote access capabilities"
        author = "Reagent"
        case = "nromanoff-win7"
        mitre = "T1219, T1055"
        severity = "critical"
        date = "2026-04-04"
    strings:
        $s1 = "Coreflood" ascii wide nocase
        $s2 = "CoreFlood.dr" ascii wide
    condition:
        any of them
}

rule PsExec_Lateral_Movement {
    meta:
        description = "PsExec lateral movement — PSEXESVC service and mang.exe payload"
        author = "Reagent"
        case = "nromanoff-win7"
        mitre = "T1570, T1021.002"
        severity = "critical"
        date = "2026-04-04"
    strings:
        $psexe1 = "PSEXESVC" ascii wide nocase
        $psexe2 = "PSEXESVC.EXE" ascii wide nocase
        $psexe3 = "psexec" ascii wide nocase
        $mang = "mang.exe" ascii wide nocase
    condition:
        any of ($psexe*) or $mang
}

rule Classified_Document_Access {
    meta:
        description = "Access to classified intelligence documents — data exfiltration indicator"
        author = "Reagent"
        case = "nromanoff-win7"
        mitre = "T1005, T1083"
        severity = "critical"
        date = "2026-04-04"
    strings:
        $doc1 = "Undercover Agent-List-Classified" ascii wide nocase
        $doc2 = "CC R&D Backstopped Accounts" ascii wide nocase
        $doc3 = "Classified" ascii wide nocase
        $doc4 = "Backstopped" ascii wide nocase
        $doc5 = "Agent-List" ascii wide nocase
    condition:
        any of ($doc1, $doc2) or
        (2 of ($doc3, $doc4, $doc5))
}
