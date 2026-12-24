function Test-CIS-AccountPolicies {
    # Creation d'un fichier temporaire pour stocker l'export secedit
    $tempFile = [System.IO.Path]::GetTempFileName()

    try {
        # Export de la politique de securite (Account Policies) sans aucune modification du systeme
        # L'argument /quiet empeche l'affichage dans la console
        secedit /export /cfg $tempFile /areas SECURITYPOLICY /quiet | Out-Null

        # Lecture du fichier. secedit exporte par defaut en UTF-16 (Unicode sous PS 5.1)
        # L'utilisation de Get-Content gere generalement bien le BOM natif du fichier
        $content = Get-Content -Path $tempFile

        # Creation d'une table de hachage pour stocker la configuration actuelle
        $secPolicy = @{}
        foreach ($line in $content) {
            # On cherche les lignes du type "Cle = Valeur" en ignorant les espaces
            if ($line -match "^([^=]+)\s*=\s*(.+)$") {
                $key = $matches[1].Trim()
                $value = $matches[2].Trim()
                $secPolicy[$key] = $value
            }
        }

        # Definition de la matrice des controles CIS avec des blocs de script pour l'evaluation
        $controls = @(
            @{ CIS = "1.1.1"; Desc = "Conserver l'historique des mots de passe"; Key = "PasswordHistorySize"; Expected = ">= 24"; Eval = { param($v) $v -ge 24 } }
            @{ CIS = "1.1.2"; Desc = "Duree de vie maximale du mot de passe"; Key = "MaximumPasswordAge"; Expected = "<= 60 et > 0"; Eval = { param($v) $v -le 60 -and $v -gt 0 } }
            @{ CIS = "1.1.3"; Desc = "Duree de vie minimale du mot de passe"; Key = "MinimumPasswordAge"; Expected = ">= 1"; Eval = { param($v) $v -ge 1 } }
            @{ CIS = "1.1.4"; Desc = "Longueur minimale du mot de passe"; Key = "MinimumPasswordLength"; Expected = ">= 14"; Eval = { param($v) $v -ge 14 } }
            @{ CIS = "1.1.5"; Desc = "Exigences de complexite du mot de passe"; Key = "PasswordComplexity"; Expected = "= 1"; Eval = { param($v) $v -eq 1 } }
            @{ CIS = "1.1.7"; Desc = "Conserver les mots de passe avec un chiffrement reversible"; Key = "ClearTextPassword"; Expected = "= 0"; Eval = { param($v) $v -eq 0 } }
            @{ CIS = "1.2.1"; Desc = "Duree de verrouillage du compte"; Key = "LockoutDuration"; Expected = ">= 15"; Eval = { param($v) $v -ge 15 } }
            @{ CIS = "1.2.2"; Desc = "Seuil de verrouillage du compte"; Key = "LockoutBadCount"; Expected = "<= 5 et > 0"; Eval = { param($v) $v -le 5 -and $v -gt 0 } }
            @{ CIS = "1.2.4"; Desc = "Reinitialiser le compteur de verrouillage apres"; Key = "ResetLockoutCount"; Expected = ">= 15"; Eval = { param($v) $v -ge 15 } }
        )

        $results = @()

        # Boucle d'evaluation de chaque controle par rapport aux donnees extraites
        foreach ($control in $controls) {
            $currentValue = $secPolicy[$control.Key]

            # Verification et gestion du cas ou la cle est totalement absente du fichier
            if ([string]::IsNullOrWhiteSpace($currentValue)) {
                $status = "NON CONFORME"
                $displayValue = "Non defini (Cle absente)"
            }
            else {
                # Conversion securisee de la valeur en entier pour les comparaisons mathematiques
                $currentValueInt = [int]$currentValue
                
                # Execution du bloc de script (Eval) correspondant au controle
                $isCompliant = & $control.Eval $currentValueInt

                if ($isCompliant) {
                    $status = "CONFORME"
                } else {
                    $status = "NON CONFORME"
                }
                
                $displayValue = $currentValue
            }

            # Construction de l'objet de sortie personnalise demande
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
    finally {
        # Nettoyage systematique du fichier temporaire, meme en cas d'erreur bloquante (try/finally)
        if (Test-Path $tempFile) {
            Remove-Item -Path $tempFile -Force
        }
    }
}

# Appel de la fonction
Test-CIS-AccountPolicies | Format-Table -AutoSize
