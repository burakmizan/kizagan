import urllib.parse
import base64
import random

class PayloadEncoder:
    """
    Encodes payloads to bypass WAF filters.
    """
    
    @staticmethod
    def to_url_encode(payload: str) -> str:
        return urllib.parse.quote(payload)

    @staticmethod
    def to_double_url_encode(payload: str) -> str:
        return urllib.parse.quote(urllib.parse.quote(payload))

    @staticmethod
    def to_hex(payload: str) -> str:
        return "".join([f"%{ord(c):02x}" for c in payload])

    @staticmethod
    def to_base64(payload: str) -> str:
        return base64.b64encode(payload.encode()).decode()

    @staticmethod
    def get_rotated_payloads(payload: str) -> list:
        """Returns a list of variations of the payload."""
        return [
            payload, # Original
            PayloadEncoder.to_url_encode(payload),
            PayloadEncoder.to_double_url_encode(payload),
            PayloadEncoder.to_hex(payload),
             # Base64 is context dependent (e.g. auth headers), usually useless in URL/Form unless decoded by backend.
             # We include it but it might not trigger SQLi unless decoded. 
             # For WAF bypass, comment variation is better but simple encoding is requested.
        ]
