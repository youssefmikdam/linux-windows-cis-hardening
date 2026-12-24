function Test-CIS-SystemHardening {
    $results = @()

    # Definition de la matrice des controles CIS (inclut le registre et les fonctionnalites Windows)
    # Les ID pour SMBv1 reprennent la nomenclature standard du CIS (18.4.2 et 18.4.3)
    $controls = @(
        @{ CIS = "18.9.3.1"; Desc = "Include command line in process creation events"; Type = "Registry"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\ProcessCreation"; Name = "IncludeCmdLine"; Expected = 1; Eval = { param($v) $v -eq 1 } }
        @{ CIS = "18.9.88.1"; Desc = "PowerShell Script Block Logging active"; Type = "Registry"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Name = "EnableScriptBlockLogging"; Expected = 1; Eval = { param($v) $v -eq 1 } }
        @{ CIS = "18.9.88.2"; Desc = "PowerShell Transcription active"; Type = "Registry"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"; Name = "EnableTranscripting"; Expected = 1; Eval = { param($v) $v -eq 1 } }
        @{ CIS = "18.10.90.1.1"; Desc = "WinRM Client - Basic auth desactive"; Type = "Registry"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client"; Name = "AllowBasic"; Expected = 0; Eval = { param($v) $v -eq 0 } }
        @{ CIS = "18.10.90.1.2"; Desc = "WinRM Client - trafic non chiffre desactive"; Type = "Registry"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client"; Name = "AllowUnencryptedTraffic"; Expected = 0; Eval = { param($v) $v -eq 0 } }
        @{ CIS = "18.10.90.2.1"; Desc = "WinRM Service - Basic auth desactive"; Type = "Registry"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "AllowBasic"; Expected = 0; Eval = { param($v) $v -eq 0 } }
        @{ CIS = "18.10.90.2.3"; Desc = "WinRM Service - trafic non chiffre desactive"; Type = "Registry"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"; Name = "AllowUnencryptedTraffic"; Expected = 0; Eval = { param($v) $v -eq 0 } }
        @{ CIS = "18.4.2"; Desc = "SMBv1 client desactive"; Type = "Feature"; Name = "SMB1Protocol"; Expected = "Disabled"; Eval = { param($v) $v -eq "Disabled" } }
        @{ CIS = "18.4.3"; Desc = "SMBv1 server desactive"; Type = "Registry"; Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; Name = "SMB1"; Expected = 0; Eval = { param($v) $v -eq 0 } }
    )

    # Boucle d'evaluation de chaque controle
    foreach ($control in $controls) {
        $currentValue = $null
        $displayValue = "Non defini"
        $status = "NON CONFORME"

        # Traitement pour les cles de registre
        if ($control.Type -eq "Registry") {
            # Verification prealable de l'existence du chemin pour ne pas planter le script
            if (Test-Path -Path $control.Path) {
                $item = Get-ItemProperty -Path $control.Path -Name $control.Name -ErrorAction SilentlyContinue
                if ($null -ne $item -and $null -ne $item.($control.Name)) {
                    $currentValue = $item.($control.Name)
                }
            }

            if ($null -eq $currentValue) {
                $displayValue = "Non defini (Cle absente)"
            } else {
                $displayValue = $currentValue.ToString()
            }
        }
        # Traitement pour les fonctionnalites Windows (SMBv1 Client)
        elseif ($control.Type -eq "Feature") {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName $control.Name -ErrorAction SilentlyContinue
            
            if ($null -eq $feature) {
                $displayValue = "Introuvable (Fonctionnalite absente)"
            } else {
                $currentValue = $feature.State.ToString()
                $displayValue = $currentValue
            }
        }

        # Application de la logique d'evaluation (bloc Eval) si une valeur a ete trouvee
        if ($null -ne $currentValue) {
            # Conversion securisee en entier pour les comparaisons mathematiques (si c'est un nombre)
            if ($control.Type -eq "Registry" -and $currentValue -match '^\d+$') {
                $isCompliant = & $control.Eval ([int]$currentValue)
            } else {
                $isCompliant = & $control.Eval $currentValue
            }

            if ($isCompliant) {
                $status = "CONFORME"
            }
        }

        # Construction de l'objet de sortie personnalise demande
        $results += [PSCustomObject]@{
            "ID CIS"         = $control.CIS
            "Description"    = $control.Desc
            "ValeurAttendue" = $control.Expected.ToString()
            "ValeurActuelle" = $displayValue
            "Statut"         = $status
        }
    }

    return $results
}

# Appel de la fonction pour affichage
Test-CIS-SystemHardening | Format-Table -AutoSize
