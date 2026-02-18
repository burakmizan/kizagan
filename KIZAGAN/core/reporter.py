import os
from datetime import datetime
import json

class Reporter:
    """
    Generates a Professional Security Report with Heatmap, Score, and Executive Summary.
    """
    REMEDIATION_DB = {
        'SQLi': 'Use Prepared Statements (Parameterized Queries). Validate input.',
        'XSS': 'Implement Content Security Policy (CSP). Encode all user output.',
        'IDOR': 'Implement strict Access Control on objects. Use random UUIDs.',
        'Port': 'Restrict access via Firewall (UFW/IPTables). Close unused ports.',
        'File': 'Remove sensitive files. specific web server rules to deny access.',
        'Header': 'Add missing security headers (HSTS, X-Frame-Options, CSP).',
        'SSL': 'Renew SSL certificate. Enforce TLS 1.2+.',
        'Default Credentials': 'Change default passwords instantly. Implement lockout.',
        'Directory': 'Disable Directory Listing.',
        'GraphQL': 'Disable Introspection in production. Rate limit queries.',
        'NoSQL': 'Sanitize inputs against NoSQL operators ($ne, $gt).',
        'Clickjacking': 'Set X-Frame-Options: DENY or SAMEORIGIN.',
        'SSRF': 'Whitelist allowed domains/IPs. Disable HTTP redirects. Use a dedicated restricted network.',
        'LFI': 'Validate user input against a whitelist of allowed files. Disable file inclusion functions.',
        'CORS': 'Restrict Access-Control-Allow-Origin to trusted domains. Do not use * with credentials.',
        'Secret': 'Rotate compromised keys immediately. Use environment variables.',
        'Permissive': 'Restrict Access-Control-Allow-Origin to trusted domains.',
        'Cloud': 'Ensure Cloud Storage Buckets are private. Disable public listing.'
    }

    def get_remediation(self, finding: str) -> str:
        finding_lower = finding.lower()
        if 'sqli' in finding_lower: return self.REMEDIATION_DB['SQLi']
        if 'xss' in finding_lower: return self.REMEDIATION_DB['XSS']
        if 'idor' in finding_lower: return self.REMEDIATION_DB['IDOR']
        if 'port' in finding_lower: return self.REMEDIATION_DB['Port']
        if 'file' in finding_lower or '.env' in finding_lower: return self.REMEDIATION_DB['File']
        if 'header' in finding_lower: return self.REMEDIATION_DB['Header']
        if 'ssl' in finding_lower: return self.REMEDIATION_DB['SSL']
        if 'default' in finding_lower: return self.REMEDIATION_DB['Default Credentials']
        if 'graphql' in finding_lower or 'schema' in finding_lower: return self.REMEDIATION_DB['GraphQL']
        if 'nosql' in finding_lower: return self.REMEDIATION_DB['NoSQL']
        if 'clickjacking' in finding_lower: return self.REMEDIATION_DB['Clickjacking']
        return "Investigate and apply specific patches."

    def calculate_score(self, vulns: list) -> int:
        """Calculates Security Health Score (0-100)."""
        score = 100
        for v in vulns:
            s = v.get('score', 0)
            if s >= 9.0: score -= 20
            elif s >= 7.0: score -= 10
            elif s >= 4.0: score -= 5
            else: score -= 1
        return max(0, score)

    def generate_report(self, results: dict):
        filename = "kizagan_report.html"
        vulns = results.get('vulns', [])
        sorted_vulns = sorted(vulns, key=lambda x: x['score'], reverse=True)
        
        # Calculate Score
        security_score = self.calculate_score(vulns)
        score_color = "#00ff66" if security_score > 80 else "#ffcc00" if security_score > 50 else "#ff3333"

        # Vulnerability Rows
        vuln_rows = ""
        for v in sorted_vulns:
            rem = self.get_remediation(v['name'])
            badge = f"<span class='badge' style='background-color: {v['color']}'>{v['severity']} ({v['score']})</span>"
            vuln_rows += f"<tr><td class='vuln-cell'>{v['name']}</td><td>{badge}</td><td class='remediation-cell'>{rem}</td></tr>"

        # Site Map Structure (Limit output to prevent massive HTML)
        site_map_html = "<ul>"
        sm = results.get("site_map", {})
        count = 0
        for page, links in sm.items():
            if count > 20: 
                site_map_html += "<li>... (Output Truncated)</li>"
                break
            site_map_html += f"<li><a href='{page}'>{page}</a><ul>"
            for l in links[:5]: # Show max 5 links per page
                 site_map_html += f"<li>{l}</li>"
            if len(links) > 5: site_map_html += f"<li>... (+{len(links)-5} more)</li>"
            site_map_html += "</ul></li>"
            count += 1
        site_map_html += "</ul>"

        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>KIZAGAN Security Assessment</title>
            <style>
                body {{ background-color: #0d0d0d; color: #e0e0e0; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; padding: 0; margin: 0; }}
                .container {{ padding: 20px; max-width: 1200px; margin: 0 auto; }}
                header {{ background: #1a1a1a; padding: 20px; border-bottom: 3px solid #ff3333; display: flex; justify-content: space-between; align-items: center; }}
                h1 {{ color: #ff3333; margin: 0; text-transform: uppercase; letter-spacing: 2px; }}
                h2 {{ color: #00ff66; border-left: 4px solid #00ff66; padding-left: 10px; margin-top: 30px; }}
                .score-box {{ text-align: right; }}
                .score-val {{ font-size: 3em; font-weight: bold; color: {score_color}; }}
                .section {{ margin-bottom: 30px; background: #121212; padding: 20px; border-radius: 8px; border: 1px solid #333; box-shadow: 0 4px 6px rgba(0,0,0,0.3); }}
                
                /* Grid Dashboard */
                .dashboard {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 20px; margin-bottom: 30px; }}
                .card {{ background: #1f1f1f; padding: 20px; border-radius: 5px; text-align: center; border-top: 3px solid #555; }}
                .card h3 {{ color: #ccc; margin-top: 0; }}
                .card .stat {{ font-size: 2em; font-weight: bold; color: #fff; }}
                
                /* Risk Heatmap (Mockup) */
                .heatmap {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
                .heat-cell {{ padding: 20px; text-align: center; border-radius: 5px; font-weight: bold; color: #111; }}
                .safe {{ background: #00ff66; }}
                .med {{ background: #ffcc00; }}
                .crit {{ background: #ff3333; }}

                table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
                th {{ background: #222; color: #00ff66; padding: 12px; text-align: left; border-bottom: 2px solid #444; }}
                td {{ padding: 12px; border-bottom: 1px solid #333; }}
                .vuln-cell {{ font-weight: bold; color: #fff; }}
                .remediation-cell {{ color: #bbb; font-style: italic; }}
                .badge {{ padding: 5px 8px; border-radius: 3px; color: #000; font-size: 0.85em; font-weight: bold; }}
                
                a {{ color: #00ccff; text-decoration: none; }}
                ul {{ color: #aaa; }}
            </style>
        </head>
        <body>
            <header>
                <div>
                    <h1>KIZAGAN</h1>
                    <small>ADVANCED SYSTEM SECURITY ARSENAL</small>
                </div>
                <div class="score-box">
                    <div>Security Score</div>
                    <div class="score-val">{security_score}/100</div>
                </div>
            </header>
            
            <div class="container">
                <!-- Dashboard -->
                <div class="dashboard">
                    <div class="card" style="border-top-color: #ff3333;">
                        <h3>Critical Issues</h3>
                        <div class="stat">{len([v for v in vulns if v['severity'] == 'CRITICAL'])}</div>
                    </div>
                    <div class="card" style="border-top-color: #ffcc00;">
                        <h3>Warnings</h3>
                        <div class="stat">{len([v for v in vulns if v['severity'] in ['HIGH', 'MEDIUM']])}</div>
                    </div>
                    <div class="card" style="border-top-color: #00ccff;">
                        <h3>Info / Open Ports</h3>
                        <div class="stat">{len([v for v in vulns if v['severity'] in ['LOW', 'INFO']])}</div>
                    </div>
                </div>

                <!-- Risk Perspective Heatmap -->
                <div class="section">
                    <h2>Risk Perspective</h2>
                    <div class="heatmap">
                        <div class="heat-cell { 'crit' if any(v['score'] > 8 for v in vulns if 'SQL' in v['name'] or 'XSS' in v['name']) else 'safe' }">
                            Application Security
                        </div>
                        <div class="heat-cell { 'crit' if any(v['score'] > 8 for v in vulns if 'Port' in v['name'] or 'SSL' in v['name']) else 'med' }">
                            Infrastructure Risk
                        </div>
                        <div class="heat-cell { 'crit' if any(v['score'] > 8 for v in vulns if 'GraphQL' in v['name'] or 'NoSQL' in v['name'] or 'SQL' in v['name']) else 'safe' }">
                             Database & API
                        </div>
                        <div class="heat-cell { 'crit' if any(v['score'] > 9 for v in vulns) else 'safe' }">
                             Overall RCE/Takeover Risk
                        </div>
                    </div>
                </div>

                <!-- Executive Summary -->
                <div class="section">
                    <h2>Scan Summary</h2>
                    <table>
                        <tr><td><strong>Target:</strong></td><td>{results.get('target')}</td></tr>
                        <tr><td><strong>Tech Stack:</strong></td><td>{', '.join(results.get('tech_stack', []))}</td></tr>
                        <tr><td><strong>SSL Validity:</strong></td><td>{results.get('ssl_info', {}).get('days_left', 'N/A')} Days</td></tr>
                    </table>
                </div>

                <!-- Site Map -->
                <div class="section">
                    <h2>Attack Surface Map (Spider)</h2>
                    <div style="max-height: 300px; overflow-y: auto;">
                        {site_map_html}
                    </div>
                </div>

                <!-- Findings -->
                <div class="section">
                    <h2>Detailed Findings & Remediation</h2>
                    { '<table><thead><tr><th>Finding</th><th>Severity</th><th>Remediation Advisory</th></tr></thead><tbody>' + vuln_rows + '</tbody></table>' if vuln_rows else '<p>No vulnerabilities found.</p>' }
                </div>
            </div>
        </body>
        </html>
        """
        
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html)
            
        return os.path.abspath(filename)
