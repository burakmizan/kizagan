from typing import Tuple

class CVSS:
    """
    CVSS v3.1 Scoring Engine for KIZAGAN.
    Maps vulnerability titles to Base Score, Severity, and Color.
    """
    
    # Static DB of common vulnerability types
    # Format: "KEYWORD": (Score, Severity, Color)
    KB = {
        "SQLi": (9.8, "CRITICAL", "#ff0000"),
        "SQL Injection": (9.8, "CRITICAL", "#ff0000"),
        "XSS": (6.1, "MEDIUM", "#ffa500"),
        "IDOR": (6.5, "MEDIUM", "#ffa500"),
        "Sensitive File": (5.3, "MEDIUM", "#ffff00"),
        "Information Disclosure": (4.3, "MEDIUM", "#ffff00"),
        "Directory Listing": (5.3, "MEDIUM", "#ffff00"),
        "Default Credentials": (9.8, "CRITICAL", "#ff0000"),
        "SSL": (3.7, "LOW", "#00ff00"),
        "Header": (3.0, "LOW", "#00ff00"),
        "Open Port": (0.0, "INFO", "#00ccff"),
        "Exposed Service": (0.0, "INFO", "#00ccff"),
        "Exposed Directory": (4.3, "MEDIUM", "#ffff00"), # Depending on the directory
        "DOM-XSS": (7.5, "HIGH", "#ffa500"),
        "Clickjacking": (4.3, "MEDIUM", "#ffff00"),
        "Hidden Parameter": (5.3, "MEDIUM", "#ffff00"),
        "Hidden Parameter Found": (5.3, "MEDIUM", "#ffff00"),
        "NoSQL Injection": (8.5, "HIGH", "#ffa500"),
        "GraphQL Exposure": (9.0, "CRITICAL", "#ff0000"),
        "Schema Exposure": (9.0, "CRITICAL", "#ff0000"),
        "SSRF": (9.1, "CRITICAL", "#ff0000"),
        "SSRF Detected": (9.1, "CRITICAL", "#ff0000"),
        "LFI": (8.5, "HIGH", "#ffa500"),
        "Path Traversal": (8.5, "HIGH", "#ffa500"),
        "CORS": (5.5, "MEDIUM", "#ffff00"),
        "Permissive CORS": (5.5, "MEDIUM", "#ffff00"),
        "Secret Found": (7.5, "HIGH", "#ffa500"),
        "High Entropy Secret": (7.5, "HIGH", "#ffa500"),
        "Public Cloud Bucket": (7.8, "HIGH", "#ffa500"),
    }

    @staticmethod
    def get_score(vuln_name: str) -> Tuple[float, str, str]:
        """
        Returns (Score, Severity, Color) based on the vulnerability name.
        Uses keyword matching.
        """
        vuln_upper = vuln_name.upper()
        
        # Priority mapping
        if "SQL" in vuln_upper: return CVSS.KB["SQLi"]
        if "XSS" in vuln_upper: return CVSS.KB["XSS"]
        if "IDOR" in vuln_upper: return CVSS.KB["IDOR"]
        if "DEFAULT CRED" in vuln_upper: return CVSS.KB["Default Credentials"]
        if "SENSITIVE FILE" in vuln_upper or ".ENV" in vuln_upper: return CVSS.KB["Sensitive File"]
        if "SSL" in vuln_upper or "CERTIFICATE" in vuln_upper: return CVSS.KB["SSL"]
        if "HEADER" in vuln_upper: return CVSS.KB["Header"]
        if "PORT" in vuln_upper or "SERVICE" in vuln_upper: return CVSS.KB["Open Port"]
        if "DIRECTORY" in vuln_upper: return CVSS.KB["Exposed Directory"]
        
        # Default
        return (0.0, "INFO", "#00ccff")
