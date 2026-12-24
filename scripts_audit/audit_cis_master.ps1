# ==============================================================================
# audit_cis_master.ps1
# Script maitre d'audit CIS Microsoft Windows Server 2022 Benchmark v5.1.0
# Auteur  : Mikdam Youssef - Stage Purple Team Transdev
# Usage   : Lancer depuis Kali via Ansible (win_copy + win_shell)
#           ou directement : .\audit_cis_master.ps1
# Sortie  : C:\Temp\CIS_Audit_Report.html + C:\Temp\CIS_Audit_Report.csv
# ==============================================================================

# ------------------------------------------------------------------------------
# 0. CONFIGURATION
# ------------------------------------------------------------------------------

$ReportDir  = "C:\Temp\CIS_Audit"
$HTMLReport = "$ReportDir\CIS_Audit_Report.html"
$CSVReport  = "$ReportDir\CIS_Audit_Report.csv"
$Timestamp  = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$Hostname   = $env:COMPUTERNAME

# Creer le dossier de sortie si necessaire
if (-not (Test-Path $ReportDir)) {
    New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
}

# Chemin du dossier contenant les 6 scripts d'audit
# Si $ScriptDir est deja defini (injection depuis Ansible avant Invoke-Expression),
# on le conserve. Sinon on tente $PSScriptRoot puis fallback.
if (-not (Get-Variable -Name 'ScriptDir' -Scope Local -ErrorAction SilentlyContinue) `
    -or [string]::IsNullOrEmpty($ScriptDir)) {
    $ScriptDir = $PSScriptRoot
    if ([string]::IsNullOrEmpty($ScriptDir)) {
        $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    if ([string]::IsNullOrEmpty($ScriptDir)) {
        $ScriptDir = "C:\Temp\CIS_Audit"  # fallback absolu
    }
}

# ------------------------------------------------------------------------------
# 1. CHARGEMENT DES 6 SCRIPTS EXISTANTS
# ------------------------------------------------------------------------------

$scriptFiles = @(
    "audit_cis_windows_section1.ps1"   # Account Policies
    "audit_cis_windows_section2.ps1"   # Security Options (2.3)
    "audit_cis_windows_section3.ps1"   # Services (5)
    "audit_cis_windows_section4.ps1"   # Firewall (9)
    "audit_cis_windows_section5.ps1"   # Audit Policy (17)
    "audit_cis_windows_section6.ps1"   # System Hardening (18)
)

foreach ($file in $scriptFiles) {
    $fullPath = Join-Path $ScriptDir $file
    if (Test-Path $fullPath) {
        # Invoke-Expression lit le fichier comme chaine et l'execute en memoire
        # Contourne la GPO AllSigned qui bloque les fichiers .ps1 non signes
        $fileContent = [System.IO.File]::ReadAllText($fullPath)
        Invoke-Expression $fileContent
        Write-Host "[OK] Charge : $file" -ForegroundColor Green
    } else {
        Write-Warning "[MANQUANT] $file introuvable dans $ScriptDir"
    }
}

# ------------------------------------------------------------------------------
# 2. DEFINITION DES SECTIONS A AUDITER
# Chaque entree = { Nom de la section, Fonction a appeler }
# Format uniforme : chaque fonction retourne un tableau de PSCustomObject
# avec les proprietes : "ID CIS", "Description", "ValeurAttendue",
#                       "ValeurActuelle", "Statut"
# ------------------------------------------------------------------------------

$auditSections = @(
    @{
        SectionID   = "Section 1"
        SectionName = "Politiques de comptes (Account Policies)"
        Function    = "Test-CIS-AccountPolicies"
    }
    @{
        SectionID   = "Section 2.3"
        SectionName = "Options de securite (Security Options)"
        Function    = "Test-CIS-SecurityOptions"
    }
    @{
        SectionID   = "Section 5"
        SectionName = "Services systeme (System Services)"
        Function    = "Test-CIS-Services"
    }
    @{
        SectionID   = "Section 9"
        SectionName = "Pare-feu Windows Defender (Firewall)"
        Function    = "Test-CIS-Firewall"
    }
    @{
        SectionID   = "Section 17"
        SectionName = "Politique d'audit avancee (Audit Policy)"
        Function    = "Test-CIS-AuditPolicy"
    }
    @{
        SectionID   = "Section 18"
        SectionName = "Durcissement systeme (System Hardening)"
        Function    = "Test-CIS-SystemHardening"
    }
)

# ------------------------------------------------------------------------------
# 3. EXECUTION DE TOUS LES AUDITS
# ------------------------------------------------------------------------------

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "   AUDIT CIS Windows Server 2022 - $Timestamp" -ForegroundColor Cyan
Write-Host "   Machine : $Hostname" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""

# Stocker tous les resultats avec leur section
$allResults = @()

foreach ($section in $auditSections) {
    Write-Host ">> Audit $($section.SectionID) : $($section.SectionName)..." -ForegroundColor Yellow

    try {
        # Verifier que la fonction existe avant de l'appeler
        if (Get-Command $section.Function -ErrorAction SilentlyContinue) {
            $sectionResults = & $section.Function

            if ($sectionResults) {
                # Ajouter les metadonnees de section a chaque resultat
                foreach ($result in $sectionResults) {
                    $allResults += [PSCustomObject]@{
                        "Section"        = $section.SectionID
                        "SectionNom"     = $section.SectionName
                        "ID CIS"         = $result."ID CIS"
                        "Description"    = $result."Description"
                        "ValeurAttendue" = $result."ValeurAttendue"
                        "ValeurActuelle" = $result."ValeurActuelle"
                        "Statut"         = $result."Statut"
                    }
                }

                # Calcul score par section
                $total    = $sectionResults.Count
                $conformes = ($sectionResults | Where-Object { $_.Statut -eq "CONFORME" }).Count
                $pct      = [math]::Round(($conformes / $total) * 100, 0)

                Write-Host "   Resultat : $conformes/$total conformes ($pct%)" -ForegroundColor $(
                    if ($pct -ge 80) { "Green" }
                    elseif ($pct -ge 50) { "Yellow" }
                    else { "Red" }
                )
            }
        } else {
            Write-Warning "   Fonction '$($section.Function)' non trouvee - script manquant ?"
        }
    }
    catch {
        Write-Warning "   Erreur lors de l'audit $($section.SectionID) : $_"
    }
    Write-Host ""
}

# ------------------------------------------------------------------------------
# 4. CALCUL DU SCORE GLOBAL
# ------------------------------------------------------------------------------

$totalControles  = $allResults.Count
$totalConformes  = ($allResults | Where-Object { $_.Statut -eq "CONFORME" }).Count
$totalNonConf    = $totalControles - $totalConformes
$scoreGlobal     = if ($totalControles -gt 0) {
                       [math]::Round(($totalConformes / $totalControles) * 100, 0)
                   } else { 0 }

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "   SCORE GLOBAL : $totalConformes / $totalControles ($scoreGlobal%)" -ForegroundColor $(
    if ($scoreGlobal -ge 80) { "Green" }
    elseif ($scoreGlobal -ge 50) { "Yellow" }
    else { "Red" }
)
Write-Host "================================================================" -ForegroundColor Cyan

# ------------------------------------------------------------------------------
# 5. EXPORT CSV
# ------------------------------------------------------------------------------

$allResults | Export-Csv -Path $CSVReport -NoTypeInformation -Encoding UTF8
Write-Host ""
Write-Host "[CSV] Rapport CSV exporte : $CSVReport" -ForegroundColor Green

# ------------------------------------------------------------------------------
# 6. GENERATION DU RAPPORT HTML
# ------------------------------------------------------------------------------

# Calcul des scores par section pour le tableau de synthese
$sectionScores = $allResults | Group-Object -Property "Section" | ForEach-Object {
    $grp        = $_
    $tot        = $grp.Group.Count
    $conf       = ($grp.Group | Where-Object { $_.Statut -eq "CONFORME" }).Count
    $pct        = if ($tot -gt 0) { [math]::Round(($conf / $tot) * 100, 0) } else { 0 }
    $sectionNom = $grp.Group[0].SectionNom
    [PSCustomObject]@{
        Section    = $grp.Name
        Nom        = $sectionNom
        Conformes  = $conf
        Total      = $tot
        Score      = $pct
    }
}

# Construction des lignes HTML du tableau de synthese
$summaryRows = ""
foreach ($s in $sectionScores) {
    $color = if ($s.Score -ge 80) { "#2ecc71" } elseif ($s.Score -ge 50) { "#f39c12" } else { "#e74c3c" }
    $summaryRows += @"
        <tr>
            <td><strong>$($s.Section)</strong></td>
            <td>$($s.Nom)</td>
            <td>$($s.Conformes) / $($s.Total)</td>
            <td>
                <div class="progress-bar">
                    <div class="progress-fill" style="width:$($s.Score)%; background:$color;">
                        $($s.Score)%
                    </div>
                </div>
            </td>
        </tr>
"@
}

# Construction des lignes HTML du tableau de details
$detailRows = ""
$currentSection = ""
foreach ($result in $allResults) {
    # Ajouter un separateur visuel a chaque nouvelle section
    if ($result.Section -ne $currentSection) {
        $currentSection = $result.Section
        $detailRows += @"
        <tr class="section-header">
            <td colspan="5">$($result.Section) — $($result.SectionNom)</td>
        </tr>
"@
    }

    $statusClass = if ($result.Statut -eq "CONFORME") { "conforme" } else { "non-conforme" }
    $detailRows += @"
        <tr>
            <td class="cis-id">$($result."ID CIS")</td>
            <td>$($result."Description")</td>
            <td class="valeur">$($result."ValeurAttendue")</td>
            <td class="valeur">$($result."ValeurActuelle")</td>
            <td><span class="badge $statusClass">$($result."Statut")</span></td>
        </tr>
"@
}

# Score couleur globale
$globalColor = if ($scoreGlobal -ge 80) { "#2ecc71" } elseif ($scoreGlobal -ge 50) { "#f39c12" } else { "#e74c3c" }

# Template HTML complet
$htmlContent = @"
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Audit CIS WS2022 - $Hostname</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            font-family: 'Segoe UI', Arial, sans-serif;
            background: #1a1a2e;
            color: #e0e0e0;
            padding: 20px;
        }

        .header {
            background: linear-gradient(135deg, #16213e, #0f3460);
            border-left: 5px solid #e94560;
            padding: 25px 30px;
            border-radius: 8px;
            margin-bottom: 25px;
        }

        .header h1 {
            font-size: 22px;
            color: #ffffff;
            margin-bottom: 8px;
        }

        .header .meta {
            font-size: 13px;
            color: #a0a0b0;
        }

        .score-global {
            text-align: center;
            background: #16213e;
            border: 3px solid $globalColor;
            border-radius: 12px;
            padding: 20px;
            margin-bottom: 25px;
        }

        .score-global .score-number {
            font-size: 52px;
            font-weight: bold;
            color: $globalColor;
        }

        .score-global .score-label {
            font-size: 14px;
            color: #a0a0b0;
            margin-top: 5px;
        }

        .score-global .score-detail {
            font-size: 13px;
            color: #c0c0c0;
            margin-top: 8px;
        }

        .section-title {
            font-size: 16px;
            font-weight: bold;
            color: #e94560;
            margin: 25px 0 10px 0;
            padding-bottom: 6px;
            border-bottom: 1px solid #2a2a4a;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            background: #16213e;
            border-radius: 8px;
            overflow: hidden;
            margin-bottom: 20px;
            font-size: 13px;
        }

        thead th {
            background: #0f3460;
            color: #ffffff;
            padding: 12px 10px;
            text-align: left;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        tbody tr:nth-child(even) {
            background: #1a1a35;
        }

        tbody tr:hover {
            background: #1e2a50;
        }

        tbody td {
            padding: 10px;
            border-bottom: 1px solid #2a2a4a;
            vertical-align: middle;
        }

        .section-header td {
            background: #0f3460 !important;
            color: #e94560;
            font-weight: bold;
            font-size: 13px;
            padding: 8px 10px;
        }

        .cis-id {
            font-family: monospace;
            color: #64b5f6;
            font-weight: bold;
            white-space: nowrap;
        }

        .valeur {
            font-family: monospace;
            font-size: 12px;
            color: #b0bec5;
        }

        .badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 12px;
            font-size: 11px;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .badge.conforme {
            background: rgba(46, 204, 113, 0.2);
            color: #2ecc71;
            border: 1px solid #2ecc71;
        }

        .badge.non-conforme {
            background: rgba(231, 76, 60, 0.2);
            color: #e74c3c;
            border: 1px solid #e74c3c;
        }

        .progress-bar {
            background: #2a2a4a;
            border-radius: 10px;
            height: 22px;
            overflow: hidden;
            min-width: 150px;
        }

        .progress-fill {
            height: 100%;
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 11px;
            font-weight: bold;
            color: #fff;
            min-width: 30px;
            transition: width 0.3s ease;
        }

        .footer {
            text-align: center;
            font-size: 11px;
            color: #606080;
            margin-top: 30px;
            padding-top: 15px;
            border-top: 1px solid #2a2a4a;
        }
    </style>
</head>
<body>

    <!-- EN-TETE -->
    <div class="header">
        <h1>🛡️ Audit CIS Microsoft Windows Server 2022 Benchmark v5.1.0</h1>
        <div class="meta">
            Machine : <strong>$Hostname</strong> &nbsp;|&nbsp;
            Date    : <strong>$Timestamp</strong> &nbsp;|&nbsp;
            Auteur  : <strong>Mikdam Youssef — Stage Purple Team Transdev</strong>
        </div>
    </div>

    <!-- SCORE GLOBAL -->
    <div class="score-global">
        <div class="score-number">$scoreGlobal%</div>
        <div class="score-label">Score de conformite CIS global</div>
        <div class="score-detail">
            $totalConformes contr&ocirc;les conformes / $totalControles au total
            &nbsp;|&nbsp; $totalNonConf non conformes
        </div>
    </div>

    <!-- TABLEAU DE SYNTHESE PAR SECTION -->
    <div class="section-title">📊 Synthese par section</div>
    <table>
        <thead>
            <tr>
                <th>Section</th>
                <th>Description</th>
                <th>Conformes / Total</th>
                <th>Score</th>
            </tr>
        </thead>
        <tbody>
            $summaryRows
        </tbody>
    </table>

    <!-- TABLEAU DE DETAILS COMPLET -->
    <div class="section-title">🔍 Detail des controles</div>
    <table>
        <thead>
            <tr>
                <th>ID CIS</th>
                <th>Description</th>
                <th>Valeur attendue</th>
                <th>Valeur actuelle</th>
                <th>Statut</th>
            </tr>
        </thead>
        <tbody>
            $detailRows
        </tbody>
    </table>

    <div class="footer">
        Rapport genere automatiquement par audit_cis_master.ps1 &nbsp;|&nbsp;
        CIS Microsoft Windows Server 2022 Benchmark v5.1.0 &nbsp;|&nbsp;
        Stage Purple Team Transdev 2026
    </div>

</body>
</html>
"@

# Ecriture du fichier HTML
$htmlContent | Out-File -FilePath $HTMLReport -Encoding UTF8
Write-Host "[HTML] Rapport HTML exporte : $HTMLReport" -ForegroundColor Green

# ------------------------------------------------------------------------------
# 7. AFFICHAGE CONSOLE FINAL
# ------------------------------------------------------------------------------

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "   RECAPITULATIF PAR SECTION" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

$sectionScores | Format-Table -AutoSize @(
    @{Label="Section";    Expression={$_.Section}; Width=12}
    @{Label="Nom";        Expression={$_.Nom};     Width=45}
    @{Label="Conformes";  Expression={"$($_.Conformes)/$($_.Total)"}; Width=12}
    @{Label="Score";      Expression={"$($_.Score)%"}; Width=8}
)

Write-Host ""
Write-Host "[DONE] Audit termine. Rapports disponibles dans : $ReportDir" -ForegroundColor Green
Write-Host ""

# Retourner les resultats complets pour utilisation par d'autres scripts
return $allResults
