
#!/usr/bin/env python3
import argparse
import re
import sys
from urllib.parse import urlparse

BANNER = r"""
 __     _______ _   _ _  __    _  _______  ___     ____  ____  _   _    _    ____  _   _    _    _   _
 \ \   / / ____| \ | | |/ /   / \|_   _|/ \ \   / /  \|  _ \| | | |  / \  |  _ \| | | |  / \  | \ | |
  \ \ / /|  _| |  \| | ' /   / _ \ | | / _ \ \ / /| |_) | | | | / _ \ | |_) | |_| | / _ \ |  \| |
   \ V / | |___| |\  | . \  / ___ \| |/ ___ \ V / |  _ <| |_| |/ ___ \|  _ <|  _  |/ ___ \| |\  |
    \_/  |_____|_| \_|_|\_\/_/   \_\_/_/   \_\_/  |_| \_\\___//_/   \_\_| \_\_| |_/_/   \_\_| \_|

        ____  _____ _____ _____ ____ _____ ___ ___  _   _
       |  _ \| ____|_   _| ____/ ___|_   _|_ _/ _ \| \ | |
       | | | |  _|   | | |  _|| |     | |  | | | | |  \| |
       | |_| | |___  | | | |__| |___  | |  | | |_| | |\  |
       |____/|_____| |_| |_____\____| |_| |___\___/|_| \_|
"""

# Tunneling / hosting indicators commonly abused in credential harvesting
TUNNEL_KEYWORDS = [
    "ngrok",
    "ngrok-free",
    "ngrok.io",
    "ngrok.app",
    "cloudfared",
    "cloudflared",
    "trycloudflare.com",
    "serveo.net",
    "serveo",
    "localhost.run",
    "localtunnel",
    "bore.pub",
]

# Social-engineering / credential-lure keywords in paths or queries
LURE_KEYWORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "update",
    "account",
    "security",
    "suspend",
    "wallet",
    "password",
    "reset",
    "confirm",
    "invoice",
    "bonus",
    "free",
    "claim",
]

# Color codes for Termux terminals
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def analyze_url(raw_url: str) -> dict:
    url = raw_url.strip()
    lower_url = url.lower()
    parsed = urlparse(url if "://" in url else f"http://{url}")

    score = 0
    findings = []

    # 1. Check scheme (http vs https)
    if lower_url.startswith("http://") or parsed.scheme == "http":
        score += 25
        findings.append(("HIGH", "Uses unencrypted HTTP instead of HTTPS"))
    elif not parsed.scheme:
        score += 15
        findings.append(("MEDIUM", "Missing explicit URL scheme"))

    # 2. Check tunneling / reverse-proxy keywords (including common typos like cloudfared)
    for kw in TUNNEL_KEYWORDS:
        if kw in lower_url:
            score += 35
            findings.append(("CRITICAL", f"Matched tunneling/hosting keyword: '{kw}'"))

    # 3. Check lure / phishing keywords
    matched_lures = [kw for kw in LURE_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", lower_url)]
    if matched_lures:
        lure_points = min(len(matched_lures) * 10, 30)
        score += lure_points
        findings.append(("MEDIUM", f"Matched lure keywords: {', '.join(matched_lures)}"))

    # 4. Check raw IPv4 address as host
    host = parsed.hostname or ""
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        score += 25
        findings.append(("HIGH", f"Uses raw IP address instead of a domain name ({host})"))

    # 5. Check '@' credential trick in URL
    if "@" in url:
        score += 30
        findings.append(("HIGH", "Contains '@' symbol (potential userinfo/redirect trick)"))

    # 6. Excessive subdomains or suspiciously long URL
    if host.count(".") >= 3:
        score += 15
        findings.append(("LOW", f"Multiple subdomains detected ({host})"))
    if len(url) > 100:
        score += 10
        findings.append(("LOW", f"Long URL ({len(url)} characters)"))

    score = min(score, 100)

    if score >= 50:
        verdict = "PHISHING / HIGH RISK"
        color = RED
    elif score >= 25:
        verdict = "SUSPICIOUS"
        color = YELLOW
    else:
        verdict = "LOW RISK"
        color = GREEN

    return {
        "url": url,
        "score": score,
        "verdict": verdict,
        "color": color,
        "findings": findings,
    }


def print_report(result: dict) -> None:
    c = result["color"]
    print(f"\n{BOLD}Target:{RESET}  {result['url']}")
    print(f"{BOLD}Score:{RESET}   {c}{result['score']}/100{RESET}")
    print(f"{BOLD}Verdict:{RESET} {c}{BOLD}{result['verdict']}{RESET}")
    if result["findings"]:
        print(f"{BOLD}Indicators:{RESET}")
        for severity, msg in result["findings"]:
            sev_color = RED if severity in ("CRITICAL", "HIGH") else YELLOW
            print(f"  [{sev_color}{severity}{RESET}] {msg}")
    else:
        print(f"  [{GREEN}INFO{RESET}] No heuristic red flags matched.")
    print("-" * 60)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Venkatavaradhan Detection - Heuristic phishing URL analyzer for Termux"
    )
    parser.add_argument("-u", "--url", help="Single URL to inspect")
    parser.add_argument("-f", "--file", help="Text file containing one URL per line")
    args = parser.parse_args()

    print(f"{CYAN}{BOLD}{BANNER}{RESET}")

    targets = []
    if args.url:
        targets.append(args.url)
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                for line in fh:
                    cleaned = line.strip()
                    if cleaned and not cleaned.startswith("#"):
                        targets.append(cleaned)
        except OSError as exc:
            print(f"{RED}[!] Error reading file: {exc}{RESET}")
            sys.exit(1)

    if not targets:
        try:
            user_input = input(f"{BOLD}Enter URL to scan:{RESET} ").strip()
            if user_input:
                targets.append(user_input)
        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            sys.exit(0)

    if not targets:
        print("No URL provided.")
        sys.exit(1)

    for target in targets:
        print_report(analyze_url(target))


if __name__ == "__main__":
    main()
