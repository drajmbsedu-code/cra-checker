# audit_logic.py
# Maps CRA Annex I requirements to Linux commands for auditing.

CRA_REQUIREMENTS = {
    "CRA Annex I (2.1) - Security by Design: Unnecessary Open Ports": {
        "description": "Checks for unnecessary open ports to reduce attack surface.",
        "command": "ss -tulpn"
    },
    "CRA Annex I (2.a) - Vulnerability Management: Unpatched Software": {
        "description": "Identifies unpatched software packages that may contain known vulnerabilities.",
        "command": "apt list --upgradable" # Note: This is for Debian/Ubuntu. A more robust solution might check distro and use yum/dnf.
    },
    "CRA Annex I (2.b) - Secure by Default: Default/Null Passwords & Root SSH Login": {
        "description": "Verifies that root SSH login is disabled and checks for accounts with empty or default passwords.",
        "commands": [
            "grep 'PermitRootLogin' /etc/ssh/sshd_config",
            "grep -E '^(root|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|gnats|nobody)::+' /etc/shadow"
        ]
    },
    "CRA Annex I (2.j) - Attack Surface Reduction: Running Services": {
        "description": "Lists all currently running system services to identify potentially unneeded active components.",
        "command": "systemctl list-units --type=service --state=running"
    }
}

if __name__ == "__main__":
    print("CRA Audit Logic Dictionary:")
    for requirement, details in CRA_REQUIREMENTS.items():
        print(f"\nRequirement: {requirement}")
        print(f"  Description: {details['description']}")
        if "command" in details:
            print(f"  Command: {details['command']}")
        elif "commands" in details:
            print(f"  Commands:")
            for cmd in details['commands']:
                print(f"    - {cmd}")