function Test-CIS-Services {
    $results = @()
    $controls = @(
        @{ 
            CIS = "5.2"; 
            Desc = "Le service Print Spooler (Spooler) doit etre desactive"; 
            ServiceName = "Spooler"; 
            Expected = "Disabled"; 
            Eval = { param($v) $v -eq "Disabled" } 
        }
    )

    # Boucle d'evaluation de chaque controle
    foreach ($control in $controls) {
        # Recuperation du service en mode silencieux pour eviter les erreurs rouges s'il est introuvable
        $svc = Get-Service -Name $control.ServiceName -ErrorAction SilentlyContinue

        # Verification et gestion du cas ou le service est totalement absent du systeme
        if ($null -eq $svc) {
            # Si le service n'est pas installe, il ne presente pas de risque (Conforme)
            $status = "CONFORME"
            $displayValue = "Introuvable (Service absent)"
        }
        else {
            # Recuperation du type de demarrage du service (ex: Automatic, Manual, Disabled)
            $currentValue = $svc.StartType.ToString()
            
            # Execution du bloc de script (Eval) correspondant au controle
            $isCompliant = & $control.Eval $currentValue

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

# Appel de la fonction 
Test-CIS-Services | Format-Table -AutoSize
