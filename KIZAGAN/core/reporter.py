import os
from datetime import datetime

class Reporter:
    """
    Generates a dark-themed HTML report with Remediation and CVSS Scores.
    """
    REMEDIATION_DB = {
        'SQLi': 'Use Prepared Statements (Parameterized Queries) for all SQL database access. Validate and sanitize input.',
        'XSS': 'Implement Content Security Policy (CSP). Contextually encode all user-supplied data on output.',
        'IDOR': 'Implement strict Access Control Checks on all object references. Use UUIDs instead of sequential IDs.',
        'Port': 'Restrict access using a firewall (UFW/IPTables). Close ports that are not meant to be public.',
        'File': 'Remove sensitive files from the production server. Configure web server to deny access to hidden files (.env, .git).',
        'Header': 'Configure the web server to send missing security headers (X-Frame-Options, HSTS, CSP).',
        'SSL': 'Renew the SSL certificate immediately. Ensure TLS 1.2 or 1.3 is enforced.',
        'Default Credentials': 'Change all default passwords immediately. Implement Account Lockout policies.',
        'Directory': 'Disable Directory Listing in web server configuration.'
    }

    def get_remediation(self, finding: str) -> str:
        """Maps a finding to a remediation string."""
        finding_lower = finding.lower()
        if 'sqli' in finding_lower: return self.REMEDIATION_DB['SQLi']
        if 'xss' in finding_lower: return self.REMEDIATION_DB['XSS']
        if 'idor' in finding_lower: return self.REMEDIATION_DB['IDOR']
        if 'port' in finding_lower: return self.REMEDIATION_DB['Port']
        if 'file' in finding_lower or '.env' in finding_lower or '.git' in finding_lower: return self.REMEDIATION_DB['File']
        if 'header' in finding_lower: return self.REMEDIATION_DB['Header']
        if 'expired' in finding_lower or 'ssl' in finding_lower: return self.REMEDIATION_DB['SSL']
        if 'default' in finding_lower: return self.REMEDIATION_DB['Default Credentials']
        if 'directory' in finding_lower: return self.REMEDIATION_DB['Directory']
        return "Investigate and patch the vulnerability."

    def generate_report(self, results: dict):
        filename = "kizagan_report.html"
        
        # Sort vulnerabilities by score (High to Low)
        # results['vulns'] is expected to be a list of dicts: {'name': str, 'score': float, 'severity': str, 'color': str}
        sorted_vulns = sorted(results.get('vulns', []), key=lambda x: x['score'], reverse=True)

        vuln_rows = ""
        for v in sorted_vulns:
            remediation = self.get_remediation(v['name'])
            
            # Severity Badge
            badge = f"<span class='badge' style='background-color: {v['color']}'>{v['severity']} ({v['score']})</span>"
            
            vuln_rows += f"""
            <tr>
                <td class="vuln-cell">{v['name']}</td>
                <td class="severity-cell">{badge}</td>
                <td class="remediation-cell">{remediation}</td>
            </tr>
            """
            
        # Add Open Ports as findings if any (These are usually separate in scan_results, let's treat them as findings too for the table?)
        # Logic in main.py should handle aggregation into 'vulns' list before passing here if we want consistent sorting.
        # But if they are separate lists, we can append them here as simple rows or rely on main to normalize.
        # Decision: main.py will normalize everything into 'vulns' list with scores.
        # But for 'open_ports' and 'hidden_dirs' which might be just INFO, we should display them separately or integrate.
        # The prompt says: "Sort the vulnerability table by Score".
        # So we should convert ports/dirs into score-able items in main.py.
        # However, to be safe, I'll display ports/directories in separate sections as well if they are not in vulns,
        # OR assume main.py puts everything important in vulns.
        # Let's keep separate sections for pure data, and vuln table for risks.

        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>KIZAGAN Security Report</title>
            <style>
                body {{ background-color: #0d0d0d; color: #e0e0e0; font-family: 'Courier New', Courier, monospace; padding: 20px; }}
                h1 {{ color: #ff3333; text-align: center; border-bottom: 2px solid #ff3333; padding-bottom: 10px; text-shadow: 0 0 10px #ff0000; }}
                h2 {{ color: #00ff66; margin-top: 0; }}
                .section {{ margin-bottom: 30px; border: 1px solid #333; padding: 15px; border-radius: 5px; background-color: #121212; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
                th {{ background-color: #1f1f1f; color: #00ff66; padding: 10px; border: 1px solid #444; text-align: left; }}
                td {{ border: 1px solid #333; padding: 10px; vertical-align: top; }}
                .vuln-cell {{ color: #ffffff; font-weight: bold; width: 40%; }}
                .severity-cell {{ width: 20%; }}
                .remediation-cell {{ color: #cccccc; width: 40%; }}
                .badge {{ padding: 5px 10px; border-radius: 4px; color: #000; font-weight: bold; font-size: 0.9em; }}
                .safe {{ color: #00ff66; padding: 10px; }}
                ul {{ list-style-type: square; color: #00ccff; }}
            </style>
        </head>
        <body>
            <h1>KIZAGAN SECURITY REPORT (EXECUTIVE)</h1>
            
            <div class="section">
                <h2>Execution Summary</h2>
                <table style="width: auto;">
                    <tr><td><strong>Target:</strong></td><td>{results.get('target')}</td></tr>
                    <tr><td><strong>Scan Date:</strong></td><td>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</td></tr>
                    <tr><td><strong>Detected Tech:</strong></td><td>{', '.join(results.get('tech_stack', []))}</td></tr>
                </table>
            </div>
            
            <div class="section">
                <h2>SSL/TLS Status</h2>
                <p><strong>Issuer:</strong> {results.get('ssl_info', {}).get('issuer', 'N/A')}</p>
                <p><strong>Validity:</strong> {results.get('ssl_info', {}).get('days_left', 'N/A')} days left</p>
            </div>

            <div class="section">
                <h2>Infrastructure & OSINT</h2>
                <h3>Open Ports</h3>
                <ul>{''.join(f'<li>{p["port"]}/tcp ({p["service"]})</li>' for p in results.get('open_ports', []))}</ul>
                { '<p class="safe">No open ports detected.</p>' if not results.get('open_ports') else '' }

                <h3>Subdomains</h3>
                <ul>{''.join(f'<li>{sub}</li>' for sub in results.get('subdomains', []))}</ul>
                { '<p class="safe">No subdomains found.</p>' if not results.get('subdomains') else '' }

                <h3>Discovered Directories</h3>
                <ul>{''.join(f'<li>{d}</li>' for d in results.get('hidden_dirs', []))}</ul>
                { '<p class="safe">No hidden paths found.</p>' if not results.get('hidden_dirs') else '' }
            </div>

            <div class="section">
                <h2>Vulnerability Findings (Ranked by Risk)</h2>
                { '<table><thead><tr><th>Finding</th><th>Severity (CVSS)</th><th>Remediation Advisory</th></tr></thead><tbody>' + vuln_rows + '</tbody></table>' if vuln_rows else '<p class="safe">No critical vulnerabilities found.</p>' }
            </div>
        </body>
        </html>
        """
        
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html)
            
        return os.path.abspath(filename)
