$allResults = @()
$functionsToCall = @(
    "Test-CIS-AccountPolicies",
    "Test-CIS-SecurityOptions",
    "Test-CIS-Firewall",
    "Test-CIS-AuditPolicy",
    "Test-CIS-SystemHardening",
    "Test-CIS-Services"
)

foreach ($func in $functionsToCall) {
    if (Get-Command $func -ErrorAction SilentlyContinue) {
        $allResults += & $func
    }
}

if ($allResults.Count -eq 0) {
    Write-Warning "L'audit n'a retourne aucun resultat."
    exit
}

$conformeCount = ($allResults | Where-Object { $_.Statut -eq "CONFORME" }).Count
$totalControls = $allResults.Count
$nonConformeCount = $totalControls - $conformeCount
$score = [math]::Round(($conformeCount / $totalControls) * 100, 1)

$summaryText = @()
$summaryText += "==================================================="
$summaryText += " RAPPORT D'AUDIT CIS - WINDOWS SERVER 2022"
$summaryText += "==================================================="
$summaryText += "Date d'execution    : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
$summaryText += "Score global        : $score %"
$summaryText += "Total des controles : $totalControls"
$summaryText += "Conformes           : $conformeCount"
$summaryText += "Non Conformes       : $nonConformeCount"
$summaryText += "---------------------------------------------------"
$summaryText += "LISTE DES NON-CONFORMITES :"

$nonConformes = $allResults | Where-Object { $_.Statut -eq "NON CONFORME" }
foreach ($nc in $nonConformes) {
    $id = $nc.ID
    if (-not $id) { $id = $nc.'ID CIS' }
    $summaryText += "- [$id] $($nc.Description)"
}
$summaryText += "==================================================="

$csvPath = "C:\temp\audit_cis_report.csv"
$txtPath = "C:\temp\audit_cis_summary.txt"

$allResults | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -Delimiter ";"
$summaryText | Set-Content -Path $txtPath -Encoding UTF8

$summaryText | ForEach-Object { Write-Output $_ }
