CRA_ANNEX_I_MAP = {
    "CRA Annex I (2.1) [Security by Design]": "ss -tulpn",
    "CRA Annex I (2.a) [Vulnerability Management]": "if command -v apt >/dev/null; then apt list --upgradable; elif command -v yum >/dev/null; then yum list updates; else echo 'No supported package manager found'; fi",
    "CRA Annex I (2.b) [Secure by Default]": "grep 'PermitRootLogin' /etc/ssh/sshd_config && cat /etc/shadow",
    "CRA Annex I (2.j) [Attack Surface Reduction]": "systemctl list-units --type=service --state=running",
}
