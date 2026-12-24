# Linux & Windows CIS Hardening

Ansible playbooks and PowerShell scripts I built to harden Linux servers and Windows Server 2022 against CIS Benchmarks (v5.1.0), plus Lynis auditing.

## What's in here

Linux (Ansible):
- `harden-ssh.yml`: SSH config hardening
- `harden-auth.yml`: PAM and lockout rules
- `harden-audit-logging.yml`: auditd and logging setup
- `harden-permissions.yml`: file and folder permissions
- `harden-sysctl.yml`: kernel/network sysctl tuning
- `harden-security-tools.yml`: baseline security packages
- `audit-lynis.yml`: runs a Lynis audit

Windows Server 2022 (Ansible + PowerShell):
- `playbook_windows_politics.yml`: local security policies
- `playbook_windows_auditpolicy.yml`: audit policies
- `playbook_windows_firewall.yml`: firewall rules
- `playbook_windows_systemhardening.yml`: registry, PowerShell logging, and WinRM settings
- `playbook_audit_cis_master.yml` / `playbook_audit_complet.yml`: full compliance audit playbooks
- `audit_cis_master.ps1`, `master_audit.ps1`, `orchestrateur.ps1`: PowerShell audit and runner scripts
- `scripts_audit/`: individual CIS section 1-6 checks

## How to run

Copy the example inventories and put your own lab IPs/users in them:

```bash
cp inventory.ini.example inventory.ini
cp inventory_windows.yml.example inventory_windows.yml
```

Encrypt your Windows password with Ansible Vault:

```bash
ansible-vault encrypt_string 'YOUR_PASSWORD' --name 'ansible_password'
```

Run a playbook:

```bash
ansible-playbook -i inventory.ini harden-ssh.yml
ansible-playbook -i inventory_windows.yml playbook_audit_cis_master.yml --vault-password-file .vault_pass
```

Real inventories, vault passwords, and raw audit reports are ignored in `.gitignore`.
