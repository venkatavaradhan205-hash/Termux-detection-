#!/usr/bin/env python3
import re
import sys
from urllib.parse import urlparse
import tldextract

# ANSI color codes for Kali terminal styling
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"

# Standard trigger keywords heavily used in phishing scams
SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'update', 'banking', 'secure', 
    'account', 'confirm', 'password', 'credential', 'suspend'
]

# Free tunneling and dynamic hosting services commonly abused in credential harvesting
TUNNEL_SERVICES = [
    'ngrok.io', 'serveo.net', 'trycloudflare.com', 'loca.lt', 'page.link'
]

def print_banner():
    try:
        import pyfiglet
        title = pyfiglet.figlet_format("VENKATAVARADHAN", font="slant", width=120)
        subtitle = pyfiglet.figlet_format("PHISHING DETECTION", font="small", width=120)
        print(f"{CYAN}{BOLD}{title}{RESET}{GREEN}{subtitle}{RESET}")
    except ImportError:
        print(f"{CYAN}{BOLD}")
        print("===============================================================")
        print("            VENKATAVARADHAN - PHISHING DETECTION               ")
        print("===============================================================")
        print(f"{RESET}")
    print(f"{YELLOW}[*] Interactive URL & Tunneling Heuristic Scanner v2.1{RESET}\n")

def analyze_url(url):
    print(f"\n[-] Analyzing URL: {url}")
    score = 0
    warnings = []

    # Ensure URL has a scheme
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    extracted = tldextract.extract(url)
    
    hostname = parsed.hostname or ""

    # 1. Check for IP address instead of domain name
    ip_pattern = re.compile(
        r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
        r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
    )
    if ip_pattern.match(hostname):
        score += 3
        warnings.append(f"{RED}[!] High Risk: URL uses a raw IP address instead of a domain name.{RESET}")

    # 2. Check for Tunneling / Free-Hosting Services (Ngrok, Serveo, Cloudflare, etc.)
    for tunnel in TUNNEL_SERVICES:
        if tunnel in hostname.lower():
            score += 4
            warnings.append(f"{RED}[!] Critical Risk: Uses a dynamic tunneling/free-hosting service ({tunnel}), frequently used in phishing attacks.{RESET}")
            break

    # 3. Check URL length
    if len(url) > 75:
        score += 1
        warnings.append(f"{YELLOW}[!] Medium Risk: Unusually long URL string detected.{RESET}")

    # 4. Check for excessive subdomains
    subdomains = extracted.subdomain.split('.')
    if len(subdomains) > 2 and extracted.subdomain:
        score += 2
        warnings.append(f"{RED}[!] High Risk: Multiple subdomains detected, potential spoofing.{RESET}")

    # 5. Check for suspicious keywords
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()]
    if found_keywords:
        score += len(found_keywords)
        warnings.append(f"{YELLOW}[!] Warning: Contains sensitive keywords: {', '.join(found_keywords)}{RESET}")

    # 6. Check if HTTP is used instead of HTTPS
    if parsed.scheme == 'http':
        score += 1
        warnings.append(f"{YELLOW}[!] Low Risk: Insecure protocol (HTTP) used.{RESET}")

    # Print Results
    print(f"--- Analysis Report ---")
    if not warnings:
        print(f"{GREEN}[+] The URL appears relatively safe based on basic heuristics.{RESET}")
    else:
        for w in warnings:
            print(w)
        print(f"\n{BOLD}[!] Threat Score: {score}/10{RESET}")
        if score >= 4:
            print(f"{RED}{BOLD}[!] STATUS: Likely Phishing / Malicious Link!{RESET}")
        else:
            print(f"{YELLOW}[!] STATUS: Suspicious, exercise caution.{RESET}")

if __name__ == "__main__":
    print_banner()
    try:
        while True:
            target_url = input(f"{CYAN}[?] Enter URL to check (or type 'exit'): {RESET}").strip()
            if target_url.lower() in ['exit', 'quit']:
                print(f"{GREEN}[*] Exiting tool. Stay safe!{RESET}")
                break
            if not target_url:
                continue
            analyze_url(target_url)
            print("\n" + "="*60 + "\n")
    except KeyboardInterrupt:
        print(f"\n{GREEN}[*] Exiting tool. Stay safe!{RESET}")
