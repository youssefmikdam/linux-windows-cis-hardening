function Test-CIS-Firewall {
    $results = @()

    # Table de correspondance pour les ID CIS exacts selon le profil
    # (Attention : Le profil Public a des ID decales pour les logs dans le CIS Benchmark)
    $idMap = @{
        "Domain"  = @{ State="9.1.1"; Inbound="9.1.2"; LogName="9.1.4"; LogSize="9.1.5"; LogBlocked="9.1.6"; LogAllowed="9.1.7" }
        "Private" = @{ State="9.2.1"; Inbound="9.2.2"; LogName="9.2.4"; LogSize="9.2.5"; LogBlocked="9.2.6"; LogAllowed="9.2.7" }
        "Public"  = @{ State="9.3.1"; Inbound="9.3.2"; LogName="9.3.6"; LogSize="9.3.7"; LogBlocked="9.3.8"; LogAllowed="9.3.9" }
    }

    # Recuperation des 3 profils (Domain, Private, Public) via la cmdlette native
    $profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue

    foreach ($profile in $profiles) {
        $profName = $profile.Name
        $ids = $idMap[$profName]

        # Si le profil n'est pas dans notre map de base, on l'ignore
        if ($null -eq $ids) { continue }

        # ---------------------------------------------------------------------
        # 1. Etat du pare-feu (Firewall state)
        # ---------------------------------------------------------------------
        $actualState = $profile.Enabled.ToString()
        $statusState = if ($actualState -eq "True") { "CONFORME" } else { "NON CONFORME" }
        $results += [PSCustomObject]@{
            "ID CIS"         = $ids.State
            "Description"    = "Etat du pare-feu"
            "Profil"         = $profName
            "ValeurAttendue" = "True"
            "ValeurActuelle" = $actualState
            "Statut"         = $statusState
        }

        # ---------------------------------------------------------------------
        # 2. Connexions entrantes (Inbound connections)
        # ---------------------------------------------------------------------
        $actualInbound = $profile.DefaultInboundAction.ToString()
        $statusInbound = if ($actualInbound -eq "Block") { "CONFORME" } else { "NON CONFORME" }
        $results += [PSCustomObject]@{
            "ID CIS"         = $ids.Inbound
            "Description"    = "Connexions entrantes (Inbound)"
            "Profil"         = $profName
            "ValeurAttendue" = "Block"
            "ValeurActuelle" = $actualInbound
            "Statut"         = $statusInbound
        }

        # ---------------------------------------------------------------------
        # 3. Nom du fichier de log (LogFileName)
        # ---------------------------------------------------------------------
        $actualLogName = $profile.LogFileName
        $statusLogName = if (-not [string]::IsNullOrWhiteSpace($actualLogName) -and $actualLogName -ne "NotConfigured") { "CONFORME" } else { "NON CONFORME" }
        $results += [PSCustomObject]@{
            "ID CIS"         = $ids.LogName
            "Description"    = "Nom du fichier de journalisation configure"
            "Profil"         = $profName
            "ValeurAttendue" = "Configure (Non vide)"
            "ValeurActuelle" = if ([string]::IsNullOrWhiteSpace($actualLogName)) { "Vide" } else { $actualLogName }
            "Statut"         = $statusLogName
        }

        # ---------------------------------------------------------------------
        # 4. Taille max du fichier de log (LogMaxSizeKilobytes)
        # ---------------------------------------------------------------------
        $actualLogSize = $profile.LogMaxSizeKilobytes
        $statusLogSize = if ($actualLogSize -ge 16384) { "CONFORME" } else { "NON CONFORME" }
        $results += [PSCustomObject]@{
            "ID CIS"         = $ids.LogSize
            "Description"    = "Taille limite du journal (KB)"
            "Profil"         = $profName
            "ValeurAttendue" = ">= 16384"
            "ValeurActuelle" = if ($null -ne $actualLogSize) { $actualLogSize.ToString() } else { "Non defini" }
            "Statut"         = $statusLogSize
        }

        # ---------------------------------------------------------------------
        # 5. Log des paquets bloques (Log dropped packets)
        # ---------------------------------------------------------------------
        $actualLogBlocked = $profile.LogBlocked.ToString()
        $statusLogBlocked = if ($actualLogBlocked -eq "True") { "CONFORME" } else { "NON CONFORME" }
        $results += [PSCustomObject]@{
            "ID CIS"         = $ids.LogBlocked
            "Description"    = "Journaliser les paquets bloques (Dropped)"
            "Profil"         = $profName
            "ValeurAttendue" = "True"
            "ValeurActuelle" = $actualLogBlocked
            "Statut"         = $statusLogBlocked
        }

        # ---------------------------------------------------------------------
        # 6. Log des connexions reussies (Log successful connections)
        # ---------------------------------------------------------------------
        $actualLogAllowed = $profile.LogAllowed.ToString()
        $statusLogAllowed = if ($actualLogAllowed -eq "True") { "CONFORME" } else { "NON CONFORME" }
        $results += [PSCustomObject]@{
            "ID CIS"         = $ids.LogAllowed
            "Description"    = "Journaliser les connexions reussies"
            "Profil"         = $profName
            "ValeurAttendue" = "True"
            "ValeurActuelle" = $actualLogAllowed
            "Statut"         = $statusLogAllowed
        }
    }

    return $results
}

# Appel de la fonction (pense a laisser Format-List pour une lecture claire dans Ansible)

Test-CIS-Firewall | Format-List
