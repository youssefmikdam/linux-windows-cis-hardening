function Test-CIS-SecurityOptions {
    $results = @()

    # -------------------------------------------------------------------------
    # 1. Controle 2.3.1.1 : Desactivation du compte Invite
    # -------------------------------------------------------------------------
    $guestExpected = "False"
    $guestDisplay = "Introuvable"
    $guestStatus = "NON CONFORME"
    
    # Utilisation du SID se terminant par -501 pour cibler le compte Invite de 
    # maniere universelle (evite les erreurs Guest vs Invite selon la langue)
    $guestAccount = Get-LocalUser | Where-Object { $_.SID -like "*-501" }
    
    if ($guestAccount) {
        $guestDisplay = $guestAccount.Enabled.ToString()
        if ($guestAccount.Enabled -eq $false) {
            $guestStatus = "CONFORME"
        }
    }

    $results += [PSCustomObject]@{
        "ID CIS"         = "2.3.1.1"
        "Description"    = "Compte Invite desactive"
        "ValeurAttendue" = $guestExpected
        "ValeurActuelle" = $guestDisplay
        "Statut"         = $guestStatus
    }


    # -------------------------------------------------------------------------
    # 2. Controles Registre (Section 2.3.x)
    # -------------------------------------------------------------------------
    $regControls = @(
        @{ CIS = "2.3.1.2";  Desc = "Limiter l'utilisation de mots de passe vides par les comptes locaux"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "LimitBlankPasswordUse"; Expected = 1 }
        @{ CIS = "2.3.11.5"; Desc = "Ne pas stocker la valeur de hachage LAN Manager"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "NoLMHash"; Expected = 1 }
        @{ CIS = "2.3.11.7"; Desc = "Niveau d'authentification LAN Manager"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "LmCompatibilityLevel"; Expected = 5 }
        @{ CIS = "2.3.17.3"; Desc = "Comportement de l'invite d'elevation pour les utilisateurs standard (UAC)"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "ConsentPromptBehaviorUser"; Expected = 0 }
        @{ CIS = "2.3.17.6"; Desc = "Executer tous les administrateurs en mode d'approbation d'administrateur (UAC)"; Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name = "EnableLUA"; Expected = 1 }
    )

    foreach ($reg in $regControls) {
        $currentValue = $null
        $displayValue = "Non defini (Cle ou valeur absente)"
        $status = "NON CONFORME"

        # Verification securisee de l'existence de l'arborescence de registre
        if (Test-Path -Path $reg.Path) {
            # Recuperation de la propriete en mode silencieux pour eviter le plantage si la cle est introuvable
            $item = Get-ItemProperty -Path $reg.Path -Name $reg.Name -ErrorAction SilentlyContinue
            
            if ($null -ne $item -and $null -ne $item.($reg.Name)) {
                $currentValue = $item.($reg.Name)
                $displayValue = $currentValue.ToString()
                
                # Comparaison de la valeur actuelle avec la valeur attendue
                if ($currentValue -eq $reg.Expected) {
                    $status = "CONFORME"
                }
            }
        }

        # Ajout du resultat a la liste globale
        $results += [PSCustomObject]@{
            "ID CIS"         = $reg.CIS
            "Description"    = $reg.Desc
            "ValeurAttendue" = $reg.Expected.ToString()
            "ValeurActuelle" = $displayValue
            "Statut"         = $status
        }
    }

    return $results
}

# Appel de la fonction pour affichage du tableau de resultats
Test-CIS-SecurityOptions | Format-List
