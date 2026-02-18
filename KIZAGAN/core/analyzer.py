import time

class ResponseAnalyzer:
    """
    Analyzes response characteristics to detect anomalies.
    """
    def __init__(self):
        self.baseline_time = 0.0
        self.baseline_size = 0
    
    def set_baseline(self, elapsed: float, size: int):
        """Sets the baseline metrics for comparison."""
        self.baseline_time = elapsed
        self.baseline_size = size

    def is_time_anomaly(self, elapsed: float, threshold: float = 4.0) -> bool:
        """
        Checks if the response time is significantly higher than baseline.
        Used for Time-Based Blind SQLi.
        """
        # If payload sleep time is usually 5s, we check if elapsed > 4s
        return elapsed > threshold

    def is_content_anomaly(self, size: int, tolerance: int = 50) -> bool:
        """
        Checks if the content size differs significantly from baseline.
        Used for Boolean-Based Blind SQLi or IDOR.
        """
        diff = abs(size - self.baseline_size)
        return diff > tolerance
