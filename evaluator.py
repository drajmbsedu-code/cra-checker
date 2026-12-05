"""Deterministic compliance verdicts for CRA-Checker audit rules.

Each checker maps the raw command output of one audit rule to a verdict:

- PASS: the deterministic check found the required security property.
- FAIL: the deterministic check found a violation.
- ERROR: the evidence is insufficient (for example a permission denied while
  collecting data, or the rule was never executed). An ERROR verdict must
  never be counted or reported as compliant.
- ADVISORY: data was collected but there is no objective pass/fail criterion;
  a human reviewer decides.

The LLM in analyzer.py only explains these verdicts; it never decides them.
Check behaviour is configured per rule in policy.yaml under the 'check' key.
"""

import logging
import re

logger = logging.getLogger(__name__)

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VERDICT_ERROR = "ERROR"
VERDICT_ADVISORY = "ADVISORY"

_INSUFFICIENT_EVIDENCE_DETAIL = (
    "Permission denied while collecting data; the rule could not be fully "
    "verified and must not be counted as compliant."
)


def evaluate_rule(result_entry):
    """
    Evaluate one audit result entry and return a deterministic verdict.

    Args:
        result_entry (dict): One entry produced by Scanner.run_audit_commands.
                             It must contain 'executed', 'permission_error',
                             'stdout', 'stderr' and the policy rule fields
                             ('id', 'mapping_id') plus the optional 'check'
                             configuration from policy.yaml.

    Returns:
        dict: {"verdict": str, "detail": str}
    """
    if not result_entry.get("executed"):
        status = result_entry.get("status") or result_entry.get("execution_status") or "unknown status"
        return {
            "verdict": VERDICT_ERROR,
            "detail": f"Rule was not executed ({status}); no compliance decision is possible.",
        }

    check_config = result_entry.get("check") or {}
    checker = _CHECKERS.get(check_config.get("type"))

    if checker is None:
        return {
            "verdict": VERDICT_ADVISORY,
            "detail": f"No deterministic check configured for check type "
                      f"'{check_config.get('type')}'. Data collected for manual review.",
        }

    try:
        outcome = checker(result_entry, check_config)
    except Exception as exc:
        logger.error("Evaluator failed for rule %s: %s", result_entry.get("id"), exc)
        return {
            "verdict": VERDICT_ERROR,
            "detail": f"Evaluator error: {exc}. The rule could not be assessed.",
        }

    # A permission error poisons the evidence. A definite FAIL stays a FAIL,
    # but anything the checker would have passed becomes ERROR instead, so a
    # permission problem can never be reported as compliant.
    if result_entry.get("permission_error") and outcome["verdict"] == VERDICT_PASS:
        return {"verdict": VERDICT_ERROR, "detail": _INSUFFICIENT_EVIDENCE_DETAIL}
    return outcome


def _check_listening_ports(result_entry, check):
    """FAIL when a socket listens on a non-loopback address outside the allowed ports."""
    stdout = result_entry.get("stdout") or ""
    allowed_public_ports = {int(p) for p in check.get("allowed_public_ports", [22])}
    public_listeners = []
    parsed_rows = 0

    for line in stdout.splitlines():
        tokens = line.split()
        if len(tokens) < 6 or tokens[0].lower() == "netid":
            continue
        state = tokens[1].upper()
        if state not in ("LISTEN", "UNCONN"):
            continue
        parsed_rows += 1
        local = tokens[4]
        address, _, port = local.rpartition(":")
        if not address and not port:
            continue
        try:
            port_number = int(port)
        except ValueError:
            continue
        address_clean = address.strip("[]")
        # IPv4-mapped IPv6 (e.g. [::ffff:127.0.0.1]) counts as its IPv4 address.
        if address_clean.lower().startswith("::ffff:"):
            address_clean = address_clean[7:]
        is_loopback = (
            address_clean.startswith("127.")
            or address_clean == "::1"
            or address_clean == "localhost"
        )
        if is_loopback or port_number in allowed_public_ports:
            continue
        public_listeners.append(local)

    if public_listeners:
        return {
            "verdict": VERDICT_FAIL,
            "detail": "Sockets listen on non-loopback addresses outside the allowed "
                      "port list: " + ", ".join(public_listeners),
        }
    if parsed_rows > 0:
        return {
            "verdict": VERDICT_PASS,
            "detail": "Only loopback sockets and allowlisted public ports are listening.",
        }
    if stdout.strip():
        return {
            "verdict": VERDICT_ADVISORY,
            "detail": "Listening-socket output was not in the expected 'ss -tulpn' format; "
                      "manual review required.",
        }
    return {
        "verdict": VERDICT_ERROR,
        "detail": "No output was collected for the listening-socket probe; cannot verify.",
    }


def _check_upgradable_packages(result_entry, check):
    """FAIL when the package manager reports upgradable packages."""
    stdout = result_entry.get("stdout") or ""
    if not stdout.strip():
        return {
            "verdict": VERDICT_ERROR,
            "detail": "No package-manager output was collected; cannot verify.",
        }
    package_lines = []

    for line in stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        lowered = text.lower()
        if lowered.startswith("listing") or lowered.startswith("last metadata"):
            continue
        tokens = text.split()
        first = tokens[0]
        # apt prints 'name/version ...'; dnf prints 'name.arch version repo'.
        if ("/" in first) or ("." in first and len(tokens) >= 3):
            package_lines.append(text)

    if package_lines:
        preview = ", ".join(package_lines[:10]) + ("..." if len(package_lines) > 10 else "")
        return {
            "verdict": VERDICT_FAIL,
            "detail": f"{len(package_lines)} package(s) have pending updates: {preview}",
        }
    exit_code = result_entry.get("exit_code")
    if exit_code not in (0, None):
        return {
            "verdict": VERDICT_ERROR,
            "detail": f"The package manager exited with code {exit_code}; its output "
                      "cannot be trusted as evidence of a clean state.",
        }
    return {
        "verdict": VERDICT_PASS,
        "detail": "The package manager reports no upgradable packages (based on the local "
                  "package index; refresh it, for example with 'apt update', before trusting "
                  "this result).",
    }


_NULL_PASSWORD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*::")


def _check_root_ssh_hardening(result_entry, check):
    """PASS only when PermitRootLogin is 'no' and no account has an empty password."""
    stdout = result_entry.get("stdout") or ""

    # sshd uses the FIRST occurrence of a keyword; everything after a Match
    # block applies only to that block. Drop-ins included via 'Include' can
    # override the main file and were not read by this probe.
    permit_value = None
    in_match_block = False
    include_present = False
    for line in stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        lowered = text.lower()
        if lowered.startswith("match ") or lowered == "match":
            in_match_block = True
            continue
        if lowered.startswith("include"):
            include_present = True
            continue
        if in_match_block:
            continue
        if lowered.startswith("permitrootlogin") and permit_value is None:
            parts = text.split()
            if len(parts) >= 2:
                permit_value = parts[1].lower()

    null_password_accounts = [
        line.split(":")[0]
        for line in stdout.splitlines()
        if _NULL_PASSWORD_RE.match(line)
    ]

    if permit_value == "yes":
        return {
            "verdict": VERDICT_FAIL,
            "detail": "PermitRootLogin is set to 'yes': direct root SSH login is allowed.",
        }
    if permit_value in ("prohibit-password", "forced-commands-only"):
        return {
            "verdict": VERDICT_FAIL,
            "detail": f"PermitRootLogin is '{permit_value}': root SSH login is still possible.",
        }
    if null_password_accounts:
        return {
            "verdict": VERDICT_FAIL,
            "detail": "Accounts with an empty password field in /etc/shadow: "
                      + ", ".join(null_password_accounts),
        }
    if permit_value == "no":
        if include_present:
            return {
                "verdict": VERDICT_ERROR,
                "detail": "PermitRootLogin is 'no' in the main sshd_config, but the configuration "
                          "contains an Include directive and drop-in files were not read; "
                          "the effective value cannot be verified.",
            }
        return {
            "verdict": VERDICT_PASS,
            "detail": "PermitRootLogin is 'no' and no accounts with empty passwords were found.",
        }
    return {
        "verdict": VERDICT_ERROR,
        "detail": "No usable PermitRootLogin value in the collected output; cannot verify.",
    }


def _check_running_services(result_entry, check):
    """FAIL on known insecure legacy services; otherwise ADVISORY with the service list."""
    stdout = result_entry.get("stdout") or ""
    risky_patterns = [p.lower() for p in check.get(
        "risky_services", ["telnet", "rsh", "rlogin", "vsftpd", "ftpd", "tftp"]
    )]
    running_services = []
    risky = []

    for line in stdout.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        unit = tokens[0]
        if unit in ("UNIT", "LOAD", "ACTIVE", "SUB") or unit.startswith("To "):
            continue
        if unit.endswith(".service") or unit.endswith(".socket") or unit.endswith(".timer"):
            running_services.append(unit)
            name = unit.rsplit(".", 1)[0].lower()
            if any(pattern in name for pattern in risky_patterns):
                risky.append(unit)

    if risky:
        return {
            "verdict": VERDICT_FAIL,
            "detail": "Insecure legacy services are running: " + ", ".join(risky),
        }
    if running_services:
        return {
            "verdict": VERDICT_ADVISORY,
            "detail": f"{len(running_services)} running services were listed for manual "
                      "review; no insecure legacy services were detected.",
        }
    return {
        "verdict": VERDICT_ERROR,
        "detail": "No running-service data was collected; cannot verify.",
    }


def _check_kernel_version(result_entry, check):
    """ADVISORY: uname -r alone cannot prove the absence of known vulnerabilities."""
    stdout = (result_entry.get("stdout") or "").strip()
    if stdout and len(stdout.splitlines()) == 1:
        return {
            "verdict": VERDICT_ADVISORY,
            "detail": f"Running kernel: {stdout}. A version string alone does not prove "
                      "the absence of known vulnerabilities; feed-based checking is out of scope.",
        }
    return {
        "verdict": VERDICT_ERROR,
        "detail": "No kernel version was collected; cannot verify.",
    }


def _check_firewall_state(result_entry, check):
    """FAIL when the firewall is inactive or not running; PASS when it is active."""
    stdout = result_entry.get("stdout") or ""
    text = " ".join(stdout.split()).lower()

    if not text:
        return {
            "verdict": VERDICT_ERROR,
            "detail": "No firewall status output was collected; cannot verify.",
        }

    # Match status fields rather than substrings anywhere in the output, so a
    # rule comment like 'inactive' cannot flip the verdict.
    fail_markers = ("status: inactive", "not running", "state off")
    pass_markers = ("status: active", "state on")
    exact_running = text == "running" or text.startswith("running")

    if any(marker in text for marker in fail_markers):
        return {
            "verdict": VERDICT_FAIL,
            "detail": "The firewall reports an inactive or not-running state.",
        }
    if any(marker in text for marker in pass_markers) or exact_running:
        return {
            "verdict": VERDICT_PASS,
            "detail": "The firewall reports an active/running state.",
        }
    return {
        "verdict": VERDICT_ADVISORY,
        "detail": f"Unrecognized firewall status output: {stdout.strip()[:200]}",
    }


_CHECKERS = {
    "listening_ports": _check_listening_ports,
    "upgradable_packages": _check_upgradable_packages,
    "root_ssh_hardening": _check_root_ssh_hardening,
    "running_services": _check_running_services,
    "kernel_version": _check_kernel_version,
    "firewall_state": _check_firewall_state,
}

REGISTERED_CHECKS = frozenset(_CHECKERS)
