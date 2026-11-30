import math
import os
import re
import sys
import json

# 1. Regex Patterns for Deterministic Matches
REGEX_PATTERNS = {
    "AWS Access Key ID": r"AKIA[0-9A-Z]{16}",
    "Stripe Standard API Key": r"sk_live_[0-9a-zA-Z]{24}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "GitHub Personal Access Token": r"ghp_[0-9a-zA-Z]{36}",
    "GitHub OAuth Token": r"gho_[0-9a-zA-Z]{36}",
    "Slack Bot Token": r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}",
    "Slack Webhook URL": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
    "Discord Bot Token": r"[a-zA-Z0-9_-]{24}\.[a-zA-Z0-9_-]{6}\.[a-zA-Z0-9_-]{27}",
    "RSA Private Key": r"-----BEGIN RSA PRIVATE KEY-----",
    "SSH Private Key": r"-----BEGIN OPENSSH PRIVATE KEY-----",
    "Generic Private Key": r"-----BEGIN PRIVATE KEY-----",
    "PGP Private Key Block": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "Database Connection String with Password": r"[a-zA-Z]+:\/\/[a-zA-Z0-9_]+:([^@\s]+)@[a-zA-Z0-9\.\-]+",
    "Generic Password Assignment": r"(?i)(password|passwd|pwd)\s*=\s*['\"]([^'\"]+)['\"]",
}

IGNORED_DIRS = {'.git', 'node_modules', '.vscode', '.idea', 'dist', 'build', '__pycache__', '.next'}
IGNORED_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.pdf', '.zip', '.tar', '.gz', '.mp4', '.woff', '.woff2', '.ttf', '.eot', '.db', '.sqlite'}

def calculate_entropy(data: str) -> float:
    if not data:
        return 0
    entropy = 0
    for x in set(data):
        p_x = float(data.count(x)) / len(data)
        entropy += - p_x * math.log2(p_x)
    return entropy

def scan_line(filepath: str, line_num: int, line: str):
    findings = []
    
    # Check for strict regex patterns
    for name, pattern in REGEX_PATTERNS.items():
        if re.search(pattern, line):
            rule_slug = name.lower().replace(" ", "-")
            findings.append({
                "rule_id": f"custom.secret.{rule_slug}",
                "title": f"Hardcoded {name} Detected",
                "description": f"Potential high-risk credential match: {name}",
                "severity": "CRITICAL",
                "tool": "CUSTOM_SCANNER",
                "file_path": filepath.replace("\\", "/"),
                "line_number": line_num,
                "code_snippet": line.strip()[:200],
                "cve_id": None
            })
            return findings
            
    # Check for high entropy (randomness)
    parts = re.split(r'[\s=:"\']+', line)
    for part in parts:
        if len(part) > 20 and not part.startswith("http") and not re.match(r'^[a-zA-Z0-9+/=]+$', part) is False:
            score = calculate_entropy(part)
            if score > 4.6:
                findings.append({
                    "rule_id": "custom.secret.high-entropy-string",
                    "title": "High Entropy Random Secret String",
                    "description": f"Detected suspicious high-entropy string (Entropy Score: {score:.2f})",
                    "severity": "HIGH",
                    "tool": "CUSTOM_SCANNER",
                    "file_path": filepath.replace("\\", "/"),
                    "line_number": line_num,
                    "code_snippet": line.strip()[:200],
                    "cve_id": None
                })
                return findings
                
    return findings

def scan_file(filepath: str, display_path: str = None):
    all_findings = []
    path_to_record = display_path if display_path else filepath
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                findings = scan_line(path_to_record, line_num, line)
                all_findings.extend(findings)
    except Exception as e:
        pass
        
    return all_findings

def scan_directory(target_dir: str):
    all_findings = []
    target_dir = os.path.abspath(target_dir)
    for root, dirs, files in os.walk(target_dir):
        # Skip ignored directories
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext in IGNORED_EXTENSIONS:
                continue
            full_path = os.path.join(root, file)
            rel_path = os.path.relpath(full_path, target_dir)
            findings = scan_file(full_path, display_path=rel_path)
            all_findings.extend(findings)
    return all_findings

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "test_code.txt"
    output_file = sys.argv[2] if len(sys.argv) > 2 else "custom_scan.json"

    print(f"Scanning {target}...")
    if os.path.isdir(target):
        results = scan_directory(target)
    else:
        results = scan_file(target)
    
    with open(output_file, "w", encoding="utf-8") as out:
        json.dump(results, out, indent=2)
        
    print(f"Scan finished! Found {len(results)} issues. Saved to {output_file}.")
