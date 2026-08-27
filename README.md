# OSINT-Domain-Comparison-Check
A python script that checks the integrated Google and other third party tags of multiple domains (websites) to map out a potential connected infrastructure. Used in OSINV of malicious/suspicious websites/domains.


To use the script you can start by downloading it in the correct working folder then launching it; 

 ` python3 domainv2.py --domains domain1[.]com domain2[.]com domain3[.]com `

this command will show you a stylized table as the script main task is to;  

   * Extracts Google AdSense Publisher IDs (`ca-pub-X`) to identify shared financial accounts.
   * Extracts Google Analytics 4 (GA4) and classic Universal Analytics tracking codes.
   * Scans for Google Tag Manager (GTM), Facebook Pixel, and Yandex Metrica identifiers.
   * Captures CSS class naming conventions (e.g., layout grids like `g-auto` or `g-bottom`) to identify if target sites were built using the same cloned website template or site-builder package.
   * Identifies underlying CMS technology by mapping WordPress endpoints (such as `xmlrpc.php` and `admin-ajax.php`).
   * Identifies potential credential-harvesting mechanisms and suspicious webhooks (such as the WordPress Newsletter Plugin `action=tnp`).
   * Scans for hardcoded developer emails and exposed Telegram Bot API tokens.
   * Connects to target servers over SSL/TLS to extract the **RSA Public Key Modulus** and SHA-256 certificate fingerprints.
   * *Note: If different domains utilize different certificates but share the same key modulus, they are cryptographically proven to use the same private key, confirming a shared administrator.*
   * Analyzes pre-downloaded HTML source files and offline PEM certificates when live network queries are not possible.


you can get the full analytical data in a JSON file by adding the JSON flag;

`python3 domainv2.py --domains domain1[.]com domain2[.]com domain3[.]com --json-out output.json`

SPECIAL NOTE
If you are working in an air-gapped environment or analyzing archived page captures, pass locally saved HTML files and certificate dumps directly:
`python3 domainv2.py --files domain1[.]html domain2[.]html --certs domain1[.]pem domain2[.]pem`
