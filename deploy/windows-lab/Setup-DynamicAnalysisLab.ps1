<#
.SYNOPSIS
    SYNDRAKON — Prépare une VM Windows neuve en laboratoire d'analyse dynamique
    de malware (TP BTL2 — Module 5, exercice 1 « Préparer le labo & détoner »).

.DESCRIPTION
    All-in-one : installe les outils (Sysinternals/ProcMon, Process Hacker,
    Autoruns, Regshot, Wireshark, YARA, FakeNet-NG, Noriben, Python, 7-Zip),
    crée l'arborescence du labo, pose un échantillon de DÉMONSTRATION INERTE
    (« HARMATTAN », aucun malware réel), et durcit l'isolement.

    ⚠ À EXÉCUTER UNIQUEMENT SUR UNE VM D'ANALYSE ISOLÉE (réseau host-only, aucune
    route vers la production), jamais sur un poste réel : le script DÉSACTIVE la
    protection temps réel de Windows Defender pour ne pas supprimer les échantillons.

.PARAMETER LabPath
    Racine du labo. Défaut : C:\malware-lab

.PARAMETER KeepDefender
    Ne pas désactiver Windows Defender (si vous gérez l'AV autrement).

.PARAMETER SkipDownloads
    Ne pas télécharger FakeNet-NG / Noriben (machine sans accès, à copier à la main).

.PARAMETER Force
    Ne pas demander la confirmation d'isolement (déploiement automatisé).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Setup-DynamicAnalysisLab.ps1

.NOTES
    SYNDRAKON / OPTIMIUM NEXUS — SENTINEL-AGENTIC-SOC. TLP:AMBER.
#>
[CmdletBinding()]
param(
    [string] $LabPath = 'C:\malware-lab',
    [switch] $KeepDefender,
    [switch] $SkipDownloads,
    [switch] $Force
)

$ErrorActionPreference = 'Stop'
function Info($m){ Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok  ($m){ Write-Host "[OK] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }
function Die ($m){ Write-Host "[X] $m" -ForegroundColor Red; exit 1 }

# --- 0. Admin + garde-fou d'isolement --------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltinRole]::Administrator)) {
    Die "À exécuter en Administrateur. Clic droit PowerShell → « Exécuter en tant qu'administrateur »."
}

Write-Host ""
Write-Host "  SYNDRAKON — Laboratoire d'analyse dynamique (BTL2 Module 5)" -ForegroundColor Magenta
Write-Host "  ---------------------------------------------------------" -ForegroundColor Magenta
Warn "Ce script configure une VM JETABLE et ISOLÉE et désactive des protections."
Warn "Ne l'exécutez JAMAIS sur une machine de production ou connectée au réseau réel."

# Avertit si la VM atteint Internet (le labo doit être host-only).
try {
    $net = Test-Connection -Count 1 -Quiet -ErrorAction SilentlyContinue 8.8.8.8
    if ($net) { Warn "Cette VM semble atteindre Internet (8.8.8.8). Un labo d'analyse doit être HOST-ONLY." }
    else      { Ok  "Pas de route directe vers Internet détectée (bon signe pour un labo isolé)." }
} catch { }

if (-not $Force) {
    $ans = Read-Host "Confirmez-vous que c'est une VM d'analyse ISOLÉE et jetable ? (oui/non)"
    if ($ans -notmatch '^(o|oui|y|yes)$') { Die "Annulé. Isolez la VM puis relancez (ou -Force)." }
}

# --- 1. Arborescence du labo -----------------------------------------------
Info "Création de l'arborescence du labo sous $LabPath"
$dirs = @("$LabPath","$LabPath\samples","$LabPath\reports","$LabPath\tools","$LabPath\tools\fakenet","$LabPath\tools\noriben")
foreach ($d in $dirs) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
Ok "Arborescence prête (samples / reports / tools)"

# --- 2. Chocolatey ---------------------------------------------------------
if (-not (Get-Command choco -ErrorAction SilentlyContinue)) {
    Info "Installation de Chocolatey"
    Set-ExecutionPolicy Bypass -Scope Process -Force
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-Expression ((New-Object Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
    $env:Path += ";$env:ProgramData\chocolatey\bin"
    Ok "Chocolatey installé"
} else { Ok "Chocolatey déjà présent" }

# --- 3. Outils d'analyse (Chocolatey) --------------------------------------
$pkgs = @(
    'sysinternals',   # ProcMon, Autoruns, Process Explorer, TCPView...
    'processhacker',  # arbre de processus + mémoire (ou systeminformer)
    'regshot',        # diff registre/fichiers avant/après
    'wireshark',      # capture réseau
    'yara',           # moteur YARA (statique + validation des règles)
    'python',         # requis par Noriben
    '7zip',           # extraction
    'git'             # récupération d'outils
)
foreach ($p in $pkgs) {
    Info "choco install $p"
    try { choco install $p -y --no-progress --ignore-checksums | Out-Null; Ok "$p installé" }
    catch { Warn "Échec installation $p — à installer manuellement ($_)" }
}

# --- 4. FakeNet-NG + Noriben (GitHub) --------------------------------------
if (-not $SkipDownloads) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    try {
        Info "Téléchargement de FakeNet-NG (dernière release GitHub)"
        $rel = Invoke-RestMethod -UseBasicParsing 'https://api.github.com/repos/mandiant/flare-fakenet-ng/releases/latest'
        $asset = $rel.assets | Where-Object { $_.name -match '\.zip$' } | Select-Object -First 1
        if ($asset) {
            $zip = "$LabPath\tools\fakenet.zip"
            Invoke-WebRequest -UseBasicParsing $asset.browser_download_url -OutFile $zip
            Expand-Archive -Path $zip -DestinationPath "$LabPath\tools\fakenet" -Force
            Remove-Item $zip -Force
            Ok "FakeNet-NG dans $LabPath\tools\fakenet"
        } else { Warn "Aucun .zip dans la release FakeNet-NG — téléchargez-le à la main." }
    } catch { Warn "FakeNet-NG non téléchargé ($_). Récupérez-le sur github.com/mandiant/flare-fakenet-ng" }

    try {
        Info "Téléchargement de Noriben (wrapper ProcMon)"
        Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/Rurik/Noriben/master/Noriben.py' `
            -OutFile "$LabPath\tools\noriben\Noriben.py"
        Ok "Noriben dans $LabPath\tools\noriben"
    } catch { Warn "Noriben non téléchargé ($_). Récupérez-le sur github.com/Rurik/Noriben" }
} else { Warn "Téléchargements ignorés (-SkipDownloads) : copiez FakeNet-NG et Noriben à la main." }

# --- 5. Durcissement du labo (Defender off + exclusion) --------------------
if (-not $KeepDefender) {
    Info "Désactivation de la protection temps réel de Windows Defender (labo isolé)"
    try {
        Add-MpPreference -ExclusionPath $LabPath -ErrorAction SilentlyContinue
        Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
        Set-MpPreference -DisableIOAVProtection $true -ErrorAction SilentlyContinue
        Ok "Defender temps réel désactivé + exclusion $LabPath"
    } catch {
        Warn "Impossible de désactiver Defender ($_)."
        Warn "La « Protection contre les falsifications » (Tamper Protection) est sans doute active :"
        Warn "  Sécurité Windows → Protection contre les virus → Gérer les paramètres → désactivez"
        Warn "  « Protection contre les falsifications », puis relancez ce script."
    }
} else { Warn "Defender laissé actif (-KeepDefender) : il risque de supprimer les échantillons." }

# --- 6. Échantillon de démonstration INERTE « HARMATTAN » ------------------
Info "Création de l'échantillon de démonstration inerte (aucun malware réel)"
$demo = @'
# ============================================================================
# HARMATTAN — échantillon de DÉMONSTRATION INERTE (TP BTL2 Module 5)
# AUCUN code malveillant : actions bénignes, visibles et RÉVERSIBLES, pour
# s'entraîner à observer processus / fichiers / registre / réseau.
#   Exécuter :  powershell -ExecutionPolicy Bypass -File .\HARMATTAN-demo.ps1
#   Nettoyer :  powershell -ExecutionPolicy Bypass -File .\HARMATTAN-demo.ps1 -Cleanup
# ============================================================================
param([switch]$Cleanup)
$marker  = "$env:APPDATA\harmattan_demo.txt"
$runName = "HarmattanDemo"
$runKey  = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

if ($Cleanup) {
    Remove-Item $marker -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $runKey -Name $runName -ErrorAction SilentlyContinue
    Write-Host "HARMATTAN demo nettoyé." ; return
}

# 1) PROCESSUS : lance un enfant powershell « masqué » (observable dans ProcMon/Process Hacker)
Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','Start-Sleep 3' | Out-Null

# 2) FICHIERS : dépose un marqueur dans %APPDATA% (observable : CreateFile)
"HARMATTAN demo - inerte - $(Get-Date -Format o)" | Out-File -Encoding ascii $marker

# 3) REGISTRE : pose une clé de persistance Run (observable : RegSetValue ; inoffensive)
New-ItemProperty -Path $runKey -Name $runName -Value "`"$marker`"" -PropertyType String -Force | Out-Null

# 4) RÉSEAU : résout un domaine « C2 » factice (observable dans FakeNet/Wireshark ; ne sort pas en labo host-only)
try { [System.Net.Dns]::GetHostAddresses("update.harmattan-c2.test") | Out-Null } catch {}

Write-Host "HARMATTAN demo exécuté : fichier déposé, clé Run ajoutée, DNS C2 émis."
Write-Host "Observez puis restaurez le snapshot (ou lancez -Cleanup)."
'@
Set-Content -Path "$LabPath\samples\HARMATTAN-demo.ps1" -Value $demo -Encoding UTF8
Ok "Échantillon : $LabPath\samples\HARMATTAN-demo.ps1 (inerte)"

# EICAR (fichier de test antivirus standard, inoffensif) pour valider la chaîne de détection
$p1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}'
$p2 = '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
Set-Content -Path "$LabPath\samples\eicar.com" -Value ($p1 + $p2) -Encoding ascii -NoNewline
Ok "Fichier de test EICAR : $LabPath\samples\eicar.com"

# --- 7. Aide-mémoire sur le Bureau -----------------------------------------
$readme = @"
LABORATOIRE D'ANALYSE DYNAMIQUE — SYNDRAKON (BTL2 Module 5)
==========================================================
Dossier du labo : $LabPath

AVANT TOUTE DÉTONATION
  1. Vérifiez le réseau en HOST-ONLY (aucune route vers la prod/Internet).
  2. PRENEZ UN SNAPSHOT « propre » de la VM (depuis l'hyperviseur).

DÉTONER & OBSERVER
  1. Démarrer FakeNet-NG : $LabPath\tools\fakenet\fakenet.exe  (admin)
  2. Lancer Process Hacker, ProcMon (ou Noriben), Wireshark.
  3. Regshot : 1er instantané.
  4. Détoner l'échantillon :
       powershell -ExecutionPolicy Bypass -File $LabPath\samples\HARMATTAN-demo.ps1
  5. Regshot : 2e instantané → Compare.
  6. Lire : arbre de processus, fichiers déposés, clés Run, DNS/HTTP (FakeNet/Wireshark).

APRÈS
  - RESTAUREZ LE SNAPSHOT (retour arrière systématique), ou nettoyez :
       powershell -ExecutionPolicy Bypass -File $LabPath\samples\HARMATTAN-demo.ps1 -Cleanup

RAPPEL SOUVERAINETÉ (HDS/RGPD) : ne téléversez jamais un échantillon sensible
vers un sandbox public (VirusTotal, Any.run).
"@
$desk = [Environment]::GetFolderPath('Desktop')
Set-Content -Path "$desk\LABO-ANALYSE-DYNAMIQUE.txt" -Value $readme -Encoding UTF8
Set-Content -Path "$LabPath\README.txt" -Value $readme -Encoding UTF8
Ok "Aide-mémoire : $desk\LABO-ANALYSE-DYNAMIQUE.txt"

# --- 8. Récapitulatif ------------------------------------------------------
Write-Host ""
Write-Host "  ======================================================" -ForegroundColor Green
Write-Host "   LABO PRÊT." -ForegroundColor Green
Write-Host "  ======================================================" -ForegroundColor Green
Write-Host "   Outils  : Sysinternals(ProcMon/Autoruns), Process Hacker, Regshot," -ForegroundColor Gray
Write-Host "             Wireshark, YARA, FakeNet-NG, Noriben, Python, 7-Zip." -ForegroundColor Gray
Write-Host "   Labo    : $LabPath  (samples / reports / tools)" -ForegroundColor Gray
Write-Host "   Échant. : HARMATTAN-demo.ps1 (inerte) + eicar.com" -ForegroundColor Gray
Write-Host ""
Warn "ÉTAPE SUIVANTE OBLIGATOIRE : prenez un SNAPSHOT de la VM maintenant,"
Warn "AVANT toute détonation. Voir l'aide-mémoire sur le Bureau."
Write-Host ""
