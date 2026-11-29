#!/usr/bin/env python3
import argparse
import re
import sys
import urllib.parse

# Console Color Palette
BLUE = "\033[94m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"

# Example Allowlisted Enterprise Domains (customize per environment)
ALLOWLISTED_DOMAINS = {
    "google.com",
    "microsoft.com",
    "adobe.com",
    "linkedin.com",
    "apple.com",
}

HIGH_RISK_TLDS = (".zip", ".mov", ".top", ".xyz", ".click", ".download")

SUSPICIOUS_PHRASES = [
    "wire transfer",
    "wire instructions",
    "update banking",
    "routing number",
    "ach",
    "click below",
    "immediate action required",
    "login link",
    "password reset",
    "verify account",
    "invoice attached",
    "contract attached",
]


def print_banner():
    """Renders the gatekeeper terminal banner."""
    print(f"{BLUE}{'=' * 60}{RESET}")
    print(f"{BLUE}      VAULTMEDIA SECURITY | INBOUND MESSAGE TRIAGE ENGINE   {RESET}")
    print(f"{BLUE}    URL, Domain & Phishing Indicator Triage Utility      {RESET}")
    print(f"{BLUE}{'=' * 60}{RESET}")


def parse_arguments():
    """Handles command-line arguments for scanning input."""
    parser = argparse.ArgumentParser(
        description="Automated triage of inbound message text or email dumps for URLs and lure phrases."
    )
    parser.add_argument("-f", "--file", help="Path to a text or email dump file to scan")
    parser.add_argument("-t", "--text", help="Raw message text string to scan")
    return parser.parse_args()


def extract_base_domain(netloc):
    """Extracts host without port and returns a simplified root/domain label."""
    host = netloc.lower().strip().split(":", 1)[0]
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def analyze_content(raw_content):
    """Evaluates URLs, TLDs, and high-risk phrases in raw message content."""
    print("\n[*] Phase 1: Extracting URLs from message content...")
    url_pattern = r"https?://[^\s<>\"')\]}]+"
    found_urls = re.findall(url_pattern, raw_content)
    unique_urls = list(dict.fromkeys(found_urls))

    print(f"[+] Found {len(unique_urls)} unique URL(s) to inspect.")

    flagged_score = 0

    print("\n[*] Phase 2: Evaluating domains and high-risk TLDs...")
    print("-" * 60)

    for url in unique_urls:
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc.lower().split(":", 1)[0]
        base_domain = extract_base_domain(parsed.netloc)

        if not host:
            print(f" {YELLOW}[!] MALFORMED URL:{RESET} '{url}' could not be parsed cleanly.")
            flagged_score += 1
            continue

        if base_domain in ALLOWLISTED_DOMAINS:
            print(f" {GREEN}[✓] ALLOWLISTED:{RESET} {host} matches allowlisted domain '{base_domain}'.")
        else:
            print(f" {RED}[!] UNVERIFIED DOMAIN:{RESET} {host} is not on the allowlist.")
            flagged_score += 1

            if host.endswith(HIGH_RISK_TLDS):
                matched_tld = next(tld for tld in HIGH_RISK_TLDS if host.endswith(tld))
                print(f" {RED}    [!] HIGH-RISK TLD:{RESET} Host uses '{matched_tld}' extension.")
                flagged_score += 2

    print("-" * 60 + "\n[*] Phase 3: Scanning for social-engineering and payment-change phrases...")
    lowered = raw_content.lower()

    for phrase in SUSPICIOUS_PHRASES:
        pattern = r"\b" + re.escape(phrase) + r"\b"
        if re.search(pattern, lowered):
            print(f" {YELLOW}[!] PHRASE MATCH:{RESET} Detected '{phrase}'")
            flagged_score += 1

    print("=" * 60)
    print("[*] Triage Assessment Complete.")
    if flagged_score >= 3:
        print(f"STATUS: {RED}HIGH RISK - HOLD & ESCALATE{RESET} (Risk Score: {flagged_score})")
        return False
    elif flagged_score > 0:
        print(f"STATUS: {YELLOW}MODERATE RISK - MANUAL VERIFICATION REQUIRED{RESET} (Risk Score: {flagged_score})")
        return False
    else:
        print(f"STATUS: {GREEN}NO INDICATORS MATCHED - STANDARD REVIEW{RESET} (Risk Score: 0)")
        return True


if __name__ == "__main__":
    print_banner()
    args = parse_arguments()

    content_to_analyze = ""
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                content_to_analyze = f.read()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"{RED}[-] Error reading file:{RESET} {exc}")
            sys.exit(1)
    elif args.text:
        content_to_analyze = args.text
    else:
        print(f"{YELLOW}[!] Provide input via -t \"text\" or -f /path/to/file.txt{RESET}")
        sys.exit(1)

    analyze_content(content_to_analyze)
