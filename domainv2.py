#!/usr/bin/env python3
"""
Cyber Threat Intelligence Domain Correlation Tool v2
Designed to analyze and correlate multiple target domains using certificate 
metadata, tracking tags, and server headers.

Supports analyzing live domains over the network or offline HTML/certificate files.
"""

import argparse
import json
import re
import socket
import ssl
import sys
import subprocess
import urllib.request
from datetime import datetime

# Regex patterns for tracking IDs and exfiltration artifacts
PATTERNS = {
    'AdSense ID': r'ca-pub-\d+',
    'Google Analytics (Universal)': r'UA-\d+-\d+',
    'Google Analytics 4': r'G-[A-Z0-9]+',
    'Google Tag Manager': r'GTM-[A-Z0-9]+',
    'Facebook Pixel': r'(?:fbq\(\s*[\'\"]init[\'\"]\s*,\s*[\'\"]|connect\.facebook\.net/en_US/fbevents\.js.*?id=)(\d+)',
    'Yandex Metrica': r'(?:watch/|mc\.yandex\.ru/metrika/.*?id=)(\d+)',
    'TikTok Pixel': r'ttq\.load\(\s*[\'\"]([A-Z0-9]+)[\'\"]',
    'Snapchat Pixel': r'snaptr\(\s*[\'\"]init[\'\"]\s*,\s*[\'\"]([a-f0-9\-]+)[\'\"]',
    'Hotjar ID': r'hjid\s*:\s*(\d+)',
    'Telegram Bot Token': r'(\d{8,10}:[A-Za-z0-9_-]{35})',
    'Exfiltration Webhook / Suspicious URL': r'(https?://[a-zA-Z0-9./_?=&-]+(?:\.php|\.json|api\.telegram\.org|discord\.com/api/webhooks)[a-zA-Z0-9./_?=&-]*)',
    'Email Address': r'([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'
}

def analyze_text(content):
    """Extracts patterns from raw text content (HTML/scripts)."""
    results = {key: [] for key in PATTERNS}
    for name, pattern in PATTERNS.items():
        matches = re.findall(pattern, content, re.IGNORECASE)
        if matches:
            cleaned_matches = []
            for m in matches:
                if isinstance(m, tuple):
                    cleaned_matches.extend([x for x in m if x])
                else:
                    cleaned_matches.append(m)
            results[name] = list(sorted(set(cleaned_matches)))
    return results

def get_cert_modulus(pem_data):
    """Extracts the SSL modulus cryptographically using openssl CLI."""
    try:
        p = subprocess.Popen(['openssl', 'x509', '-noout', '-modulus'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = p.communicate(input=pem_data)
        if p.returncode == 0:
            return stdout.strip().replace("Modulus=", "")
    except Exception as e:
        return f"Extraction failed: {str(e)}"
    return "N/A"

def get_cert_fingerprint(pem_data, algo='sha256'):
    """Extracts SSL certificate fingerprint using openssl CLI."""
    try:
        p = subprocess.Popen(['openssl', 'x509', '-noout', f'-{algo}'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = p.communicate(input=pem_data)
        if p.returncode == 0:
            return stdout.strip().split('=')[1].strip()
    except Exception as e:
        return f"Fingerprint failed: {str(e)}"
    return "N/A"

def analyze_html(url_or_filepath, is_file=False):
    """Fetches or reads HTML content and parses trackers."""
    if is_file:
        try:
            with open(url_or_filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            return analyze_text(content)
        except Exception as e:
            return {k: [f"Error reading file: {str(e)}"] for k in PATTERNS}
            
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ThreatIntelAnalyzer/2.0'}
    urls_to_try = [url_or_filepath, f"http://www.{url_or_filepath.replace('http://', '').replace('https://', '')}"]
    
    html_content = ""
    for target_url in urls_to_try:
        try:
            req = urllib.request.Request(target_url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as response:
                html_content = response.read().decode('utf-8', errors='ignore')
                break
        except Exception:
            continue
            
    if not html_content:
        return {k: ["Failed to fetch HTML"] for k in PATTERNS}
        
    return analyze_text(html_content)

def get_ssl_certificate(domain, port=443):
    """Retrieves and parses SSL certificate details."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    try:
        with socket.create_connection((domain, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                pem = ssl.DER_cert_to_PEM_cert(cert)
                parsed_cert = ssock.getpeercert()
                return parsed_cert, pem
    except Exception as e:
        return None, str(e)

def extract_cert_details(parsed_cert, pem):
    """Extracts critical fields from the parsed certificate and PEM."""
    if not parsed_cert and not pem:
        return "Failed to parse certificate"
        
    details = {}
    if parsed_cert:
        details['Subject'] = dict(x[0] for x in parsed_cert.get('subject', []))
        details['Issuer'] = dict(x[0] for x in parsed_cert.get('issuer', []))
        details['Not Before'] = parsed_cert.get('notBefore')
        details['Not After'] = parsed_cert.get('notAfter')
        details['Serial Number'] = parsed_cert.get('serialNumber')
        details['Subject Alternative Names'] = [san[1] for san in parsed_cert.get('subjectAltName', [])]
    
    if pem:
        details['Modulus'] = get_cert_modulus(pem)
        details['SHA-256 Fingerprint'] = get_cert_fingerprint(pem, 'sha256')
        details['SHA-1 Fingerprint'] = get_cert_fingerprint(pem, 'sha1')
        
    return details

def analyze_domain(domain):
    """Runs complete forensic scan on a single domain."""
    print(f"[*] Analyzing {domain}...")
    clean_dom = domain.replace('http://', '').replace('https://', '').split('/')[0]
    
    # 1. SSL Scan
    parsed_cert, pem = get_ssl_certificate(clean_dom)
    cert_details = extract_cert_details(parsed_cert, pem) if (parsed_cert or pem and "failed" not in pem) else f"SSL connection failed: {pem}"
    
    # 2. HTML Analytics Scan
    html_details = analyze_html(f"https://{clean_dom}")
    
    # 3. Resolve IP
    try:
        ip_address = socket.gethostbyname(clean_dom)
    except socket.gaierror:
        ip_address = "Resolution failed"
        
    return {
        'Type': 'Live Domain',
        'Target': clean_dom,
        'IP': ip_address,
        'SSL Certificate': cert_details,
        'Analytics & Tracking': html_details
    }

def analyze_file_pair(html_file, cert_file=None):
    """Analyzes offline local files."""
    print(f"[*] Analyzing offline files: HTML={html_file}, Cert={cert_file or 'N/A'}...")
    
    # Parse HTML File
    html_details = analyze_html(html_file, is_file=True)
    
    # Parse Certificate File if provided
    cert_details = "Not provided"
    if cert_file:
        try:
            with open(cert_file, 'r', encoding='utf-8', errors='ignore') as f:
                pem = f.read()
            if "BEGIN CERTIFICATE" in pem:
                cert_details = {
                    'Modulus': get_cert_modulus(pem),
                    'SHA-256 Fingerprint': get_cert_fingerprint(pem, 'sha256'),
                    'SHA-1 Fingerprint': get_cert_fingerprint(pem, 'sha1')
                }
            else:
                cert_details = "Invalid PEM certificate format"
        except Exception as e:
            cert_details = f"Error reading certificate: {str(e)}"
            
    return {
        'Type': 'Offline File Pair',
        'Target': html_file,
        'IP': 'N/A (Offline)',
        'SSL Certificate': cert_details,
        'Analytics & Tracking': html_details
    }

def print_comparison_table(results):
    """Prints a highly detailed structured correlation matrix in console."""
    print("\n" + "="*120)
    print("                      CYBER THREAT INTELLIGENCE CO-OWNERSHIP & TRACKING CORRELATION MATRIX")
    print("="*120)
    
    targets = [res['Target'] for res in results]
    print(f"{'Indicator / Field':<35} | " + " | ".join([f"{t:<25}" for t in targets]))
    print("-" * 120)
    
    # IP Address
    ips = [res['IP'] for res in results]
    print(f"{'Resolved IP':<35} | " + " | ".join([f"{ip:<25}" for ip in ips]))
    print("-" * 120)
    
    # SSL Modulus
    moduli = []
    for res in results:
        ssl_data = res['SSL Certificate']
        if isinstance(ssl_data, dict):
            mod_val = ssl_data.get('Modulus', 'N/A')
            if mod_val != 'N/A' and len(mod_val) > 15:
                # Show first 8 and last 8 chars of modulus
                moduli.append(f"{mod_val[:8]}...{mod_val[-8:]}")
            else:
                moduli.append(mod_val[:25])
        else:
            moduli.append('N/A')
    print(f"{'SSL Key Modulus (Hash)':<35} | " + " | ".join([f"{m:<25}" for m in moduli]))
    
    # SSL SHA-256
    sha256s = []
    for res in results:
        ssl_data = res['SSL Certificate']
        if isinstance(ssl_data, dict):
            sha_val = ssl_data.get('SHA-256 Fingerprint', 'N/A')
            sha256s.append(f"{sha_val[:10]}...{sha_val[-10:]}" if len(sha_val) > 20 else sha_val[:25])
        else:
            sha256s.append('N/A')
    print(f"{'SSL SHA-256 Fingerprint':<35} | " + " | ".join([f"{s:<25}" for s in sha256s]))
    print("-" * 120)
    
    # Trackers
    for tag_name in PATTERNS:
        row_values = []
        for res in results:
            analytics = res['Analytics & Tracking']
            if isinstance(analytics, dict):
                found_tags = analytics.get(tag_name, [])
                if isinstance(found_tags, list) and found_tags:
                    first_val = found_tags[0]
                    # Format representation
                    if len(first_val) > 22:
                        repr_val = f"{first_val[:10]}...{first_val[-10:]}"
                    else:
                        repr_val = first_val
                    row_values.append(f"{repr_val} (+{len(found_tags)-1})" if len(found_tags) > 1 else repr_val)
                else:
                    row_values.append("None")
            else:
                row_values.append("Failed")
        print(f"{tag_name:<35} | " + " | ".join([f"{val:<25}" for val in row_values]))
        
    print("="*120 + "\n")

def main():
    parser = argparse.ArgumentParser(description="CTI Correlation Tool v2")
    parser.add_argument('--domains', nargs='*', help='List of live domains to scan')
    parser.add_argument('--files', nargs='*', help='List of offline HTML files to scan')
    parser.add_argument('--certs', nargs='*', help='Optional matched list of cert files corresponding to --files')
    parser.add_argument('--json-out', help='Path to save output as JSON file')
    
    args = parser.parse_args()
    
    # Default to analyzing the target domains if nothing provided
    if not args.domains and not args.files:
        args.domains = ['wadifa10.com', 'job.choftv.online', 'anapecjobs.com']
        
    results = []
    
    if args.domains:
        for domain in args.domains:
            res = analyze_domain(domain)
            results.append(res)
            
    if args.files:
        for i, html_file in enumerate(args.files):
            cert_file = args.certs[i] if (args.certs and i < len(args.certs)) else None
            res = analyze_file_pair(html_file, cert_file)
            results.append(res)
            
    print_comparison_table(results)
    
    if args.json_out:
        with open(args.json_out, 'w') as f:
            json.dump(results, f, indent=4, default=str)
        print(f"[*] Full detailed report exported to JSON: {args.json_out}")

if __name__ == '__main__':
    main()
