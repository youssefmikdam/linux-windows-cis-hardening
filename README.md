# Linux & Windows CIS Hardening (Ansible & PowerShell)

Automated, idempotent security hardening and compliance auditing for Linux servers and Windows Server 2022, aligned with **CIS Benchmarks (v5.1.0)** and **Lynis**.

## Repository Structure

### Linux Hardening & Auditing (Ansible)
- `harden-ssh.yml` — SSH daemon hardening
- `harden-auth.yml` — PAM & authentication lockout policies
- `harden-audit-logging.yml` — Auditd & system logging rules
- `harden-permissions.yml` — File and directory permission enforcement
- `harden-sysctl.yml` — Kernel and network `sysctl` hardening
- `harden-security-tools.yml` — Baseline security tooling deployment
- `audit-lynis.yml` — Automated Lynis security audit

### Windows Server 2022 Hardening & Auditing (Ansible & PowerShell)
- `playbook_windows_politics.yml` — Local security policies
- `playbook_windows_auditpolicy.yml` — Advanced audit policy configuration
- `playbook_windows_firewall.yml` — Windows Firewall rules
- `playbook_windows_systemhardening.yml` — Registry, PowerShell logging & WinRM hardening
- `playbook_audit_cis_master.yml` / `playbook_audit_complet.yml` — Orchestrated compliance audits
- `audit_cis_master.ps1` / `master_audit.ps1` / `orchestrateur.ps1` — PowerShell audit & orchestration scripts
- `scripts_audit/` — Modular CIS Windows Server 2022 audit scripts (Sections 1–6)

## Usage

1. Copy the example inventory files and update them with your own target hosts:
```bash
cp inventory.ini.example inventory.ini
cp inventory_windows.yml.example inventory_windows.yml
```

2. Store sensitive credentials with Ansible Vault (never commit `.vault_pass` or real inventories):
```bash
ansible-vault encrypt_string 'YOUR_PASSWORD' --name 'ansible_password'
```

3. Run a playbook:
```bash
ansible-playbook -i inventory.ini harden-ssh.yml
ansible-playbook -i inventory_windows.yml playbook_audit_cis_master.yml --vault-password-file .vault_pass
```

## Security Notice
All real hostnames, IP addresses, credentials, vault passwords, and raw audit logs are excluded via `.gitignore`.
