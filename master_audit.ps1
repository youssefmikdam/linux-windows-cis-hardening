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
