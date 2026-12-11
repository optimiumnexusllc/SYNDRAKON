/*
 * SYNDRAKON — jeu de règles YARA de production
 * À déployer sur les agents SENTINEL-AGENTIC-SOC (FIM + active-response).
 */

rule SYNDRAKON_PowerShell_Encoded_Stager
{
    meta:
        author = "SYNDRAKON — OPTIMIUM NEXUS"
        description = "Stager PowerShell encodé/masqué (chargeur en mémoire)"
        attack = "T1059.001"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
        severity = "high"
    strings:
        $enc1 = "-enc" ascii wide nocase
        $enc2 = "-EncodedCommand" ascii wide nocase
        $hid  = "-w hidden" ascii wide nocase
        $nop  = "-nop" ascii wide nocase
        $b64  = "FromBase64String" ascii wide nocase
        $iex  = "IEX" ascii wide nocase
        $dl   = "DownloadString" ascii wide nocase
        $gz   = "GzipStream" ascii wide nocase
    condition:
        ($enc1 or $enc2) and (2 of ($hid, $nop, $b64, $iex, $dl, $gz))
}

rule SYNDRAKON_Dropped_Executable_Loader
{
    meta:
        author = "SYNDRAKON — OPTIMIUM NEXUS"
        description = "Exécutable déposé usurpant un nom système / chargé via LOLBin"
        attack = "T1036.005 / T1204.002"
        severity = "high"
    strings:
        $mz   = { 4D 5A }                       // en-tête PE
        $t1   = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $t2   = "\\ProgramData\\" ascii wide nocase
        $svc  = "svchost" ascii wide nocase
        $run  = "rundll32" ascii wide nocase
        $msh  = "mshta" ascii wide nocase
    condition:
        $mz at 0 and 1 of ($t1, $t2) and 1 of ($svc, $run, $msh)
}

rule SYNDRAKON_EICAR_Test
{
    meta:
        author = "SYNDRAKON — OPTIMIUM NEXUS"
        description = "Fichier de test EICAR — validation inoffensive de la chaine de detection"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
        severity = "info"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
