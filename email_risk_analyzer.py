import re

def analyze_email(subject, body):
    risk_score = 0
    flags = []
    combined_text = f"{subject}\n{body}"

    # 1. Check for Urgent / Threatening Language
    urgent_patterns = [
        r"\burgent\b", r"\bimmediate action\b", r"\baccount suspended\b",
        r"\bverify your account\b", r"\b24 hours\b", r"\bunauthorized login\b",
        r"\bfinal warning\b", r"\bact now\b"
    ]
    found_urgent = [p.strip(r"\b") for p in urgent_patterns if re.search(p, combined_text, re.IGNORECASE)]
    if found_urgent:
        risk_score += 2
        flags.append(f"Urgent/pressure language detected: {', '.join(found_urgent)}")

    # 2. Check for Sensitive Data Prompts
    sensitive_patterns = [
        r"\bpassword\b", r"\bcredit card\b", r"\bssn\b", r"\bsocial security\b",
        r"\bpin\b", r"\botp\b", r"\bbank account\b", r"\blogin credentials\b"
    ]
    found_sensitive = [p.strip(r"\b") for p in sensitive_patterns if re.search(p, combined_text, re.IGNORECASE)]
    if found_sensitive:
        risk_score += 3
        flags.append(f"Requests sensitive information: {', '.join(found_sensitive)}")

    # 3. Check for Suspicious Links (HTTP, IP addresses, or URL shorteners)
    urls = re.findall(r"https?://[^\s]+", combined_text, re.IGNORECASE)
    if urls:
        for url in urls:
            if url.lower().startswith("http://"):
                risk_score += 2
                flags.append(f"Unencrypted HTTP link found: {url}")
            elif re.search(r"https?://\d+\.\d+\.\d+\.\d+", url):
                risk_score += 3
                flags.append(f"Raw IP address used in URL: {url}")
            elif any(shortener in url.lower() for shortener in ["bit.ly", "tinyurl", "t.co", "goo.gl", "rb.gy"]):
                risk_score += 2
                flags.append(f"Shortened URL hiding destination: {url}")
            else:
                risk_score += 1
                flags.append(f"External link present (verify domain): {url}")

    # Classify Risk Level
    if risk_score == 0:
        risk_level = "LOW RISK (Safe)"
    elif risk_score <= 3:
        risk_level = "MODERATE RISK (Suspicious)"
    else:
        risk_level = "HIGH RISK (Likely Phishing)"

    return risk_level, flags

def main():
    print("--- Email Risk Analyzer ---")
    subject = input("Enter Email Subject: ").strip()
    print("Enter Email Body (type 'END' on a new line when finished):")
    
    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)
    body = "\n".join(lines)

    if not subject and not body:
        print("Error: Email content cannot be empty.")
        return

    risk_level, flags = analyze_email(subject, body)

    print(f"\nAnalysis Result: {risk_level}")
    if flags:
        print("Detected Red Flags:")
        for flag in flags:
            print(f" - [!] {flag}")
    else:
        print("No obvious phishing indicators found.")

if __name__ == "__main__":
    main()
