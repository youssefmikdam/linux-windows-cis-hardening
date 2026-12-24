function Test-CIS-AuditPolicy {
    $results = @()
    # 1. Execution de auditpol avec le parametre /r (format CSV)
    # On saute la 1ere ligne (en-tetes) pour extraire uniquement les donnees
    $auditData = auditpol /get /category:* /r | Select-Object -Skip 1

    # 2. Creation d'une table de hachage pour stocker la configuration actuelle
    $auditMap = @{}
    foreach ($line in $auditData) {
        if (-not [string]::IsNullOrWhiteSpace($line)) {
            $parts = $line -split ','
            # On s'assure d'avoir assez de colonnes. Le GUID est a l'index 3, la valeur a l'index 4.
            if ($parts.Count -ge 5) {
                $guid = $parts[3].Trim()
                $setting = $parts[4].Trim()
                $auditMap[$guid] = $setting
            }
        }
    }

    # 3. Definition de la matrice des controles CIS
    # Le bloc Eval utilise des Regex pour detecter les mots francais sans se soucier des accents casses par WinRM
    $controls = @(
        @{ CIS="17.1.1"; Desc="Audit Credential Validation"; Key="{0CCE923F-69AE-11D9-BED3-505054503030}"; Expected="Success and Failure"; Eval={ param($v) ($v -match "ussite|Succ|Success") -and ($v -match "chec|Failure") } }
        @{ CIS="17.2.6"; Desc="Audit User Account Management"; Key="{0CCE9235-69AE-11D9-BED3-505054503030}"; Expected="Success and Failure"; Eval={ param($v) ($v -match "ussite|Succ|Success") -and ($v -match "chec|Failure") } }
        @{ CIS="17.5.1"; Desc="Audit Account Lockout"; Key="{0CCE9217-69AE-11D9-BED3-505054503030}"; Expected="Inclut Failure"; Eval={ param($v) $v -match "chec|Failure" } }
        @{ CIS="17.5.4"; Desc="Audit Logon"; Key="{0CCE9215-69AE-11D9-BED3-505054503030}"; Expected="Success and Failure"; Eval={ param($v) ($v -match "ussite|Succ|Success") -and ($v -match "chec|Failure") } }
        @{ CIS="17.5.5"; Desc="Audit Other Logon/Logoff Events"; Key="{0CCE921C-69AE-11D9-BED3-505054503030}"; Expected="Success and Failure"; Eval={ param($v) ($v -match "ussite|Succ|Success") -and ($v -match "chec|Failure") } }
        @{ CIS="17.6.2"; Desc="Audit File Share"; Key="{0CCE9224-69AE-11D9-BED3-505054503030}"; Expected="Success and Failure"; Eval={ param($v) ($v -match "ussite|Succ|Success") -and ($v -match "chec|Failure") } }
        @{ CIS="17.7.1"; Desc="Audit Audit Policy Change"; Key="{0CCE922F-69AE-11D9-BED3-505054503030}"; Expected="Inclut Success"; Eval={ param($v) $v -match "ussite|Succ|Success" } }
        @{ CIS="17.9.3"; Desc="Audit Security State Change"; Key="{0CCE9210-69AE-11D9-BED3-505054503030}"; Expected="Inclut Success"; Eval={ param($v) $v -match "ussite|Succ|Success" } }
    )

    # 4. Boucle d'evaluation de chaque controle par rapport aux donnees extraites
    foreach ($control in $controls) {
        $currentValue = $auditMap[$control.Key]

        # Verification et gestion du cas ou la cle est totalement absente
        if ([string]::IsNullOrWhiteSpace($currentValue)) {
            $status = "NON CONFORME"
            $displayValue = "Non defini"
        }
        else {
            # Execution du bloc de script (Eval) correspondant au controle
            $isCompliant = & $control.Eval $currentValue

            if ($isCompliant) {
                $status = "CONFORME"
            } else {
                $status = "NON CONFORME"
            }
            
            # On conserve la valeur brute retournee par le systeme (ex: "Reussite", "Pas d'audit")
            $displayValue = $currentValue
        }

        # Construction de l'objet de sortie
        $results += [PSCustomObject]@{
            "ID CIS"         = $control.CIS
            "Description"    = $control.Desc
            "ValeurAttendue" = $control.Expected
            "ValeurActuelle" = $displayValue
            "Statut"         = $status
        }
    }
    
    return $results
}

# Appel de la fonction 
Test-CIS-AuditPolicy | Format-List
