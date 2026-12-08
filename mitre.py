"""MITRE ATT&CK mapping and response recommendations for every detection type."""

TECHNIQUES = {
    "brute_force":     ("T1110",     "Brute Force",                        "Credential Access"),
    "spraying":        ("T1110.003", "Password Spraying",                  "Credential Access"),
    "valid_accounts":  ("T1078",     "Valid Accounts",                     "Initial Access"),
    "web_exploit":     ("T1190",     "Exploit Public-Facing Application",  "Initial Access"),
    "active_scan":     ("T1595",     "Active Scanning",                    "Reconnaissance"),
    "port_scan":       ("T1046",     "Network Service Discovery",          "Discovery"),
    "ping_sweep":      ("T1018",     "Remote System Discovery",            "Discovery"),
    "cleartext":       ("T1040",     "Network Sniffing",                   "Credential Access"),
    "dos":             ("T1498",     "Network Denial of Service",          "Impact"),
    "exposed_service": ("T1133",     "External Remote Services",           "Initial Access"),
    "coordinated":     ("-",         "Multi-stage activity",               "Multiple"),
}

RECOMMEND = {
    "brute_force": "Block the source IP, enforce account lockout and MFA, and review the targeted accounts.",
    "spraying": "Block the source IP, force password resets for the tried accounts and enable MFA.",
    "valid_accounts": "Treat the account as compromised: reset its credentials, kill active sessions, review its recent activity.",
    "web_exploit": "Block the source IP, patch/validate input handling in the targeted endpoint, and review the web server for signs of compromise.",
    "active_scan": "Block the source IP and rate-limit requests; make sure no sensitive files or admin panels are publicly reachable.",
    "port_scan": "Block the scanning IP at the firewall and close or filter every port that does not need to be public.",
    "ping_sweep": "Block or rate-limit ICMP from the source and review which hosts answered.",
    "cleartext": "Replace the cleartext protocol (FTP/Telnet/HTTP Basic) with an encrypted one (SFTP/SSH/HTTPS) and rotate exposed credentials.",
    "dos": "Enable SYN cookies / rate limiting and upstream DDoS filtering; block the offending sources.",
    "exposed_service": "Restrict the service to trusted IPs via firewall/VPN, or disable it if unused.",
    "coordinated": "The same IP is active in several data sources. Prioritise it: block it and investigate every host it touched.",
}


def info(key):
    t = TECHNIQUES.get(key, ("-", key or "Unknown", "Unknown"))
    return {"id": t[0], "name": t[1], "tactic": t[2]}


def label(key):
    i = info(key)
    return i["name"] if i["id"] == "-" else f'{i["id"]} {i["name"]}'


def tactic(key):
    return info(key)["tactic"]
