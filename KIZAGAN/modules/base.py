from abc import ABC, abstractmethod
from rich.console import Console

class BaseModule(ABC):
    """
    Abstract Base Class for all KIZAGAN attack modules.
    Enforces a standard structure for plugins.
    """
    
    def __init__(self, console: Console):
        self.console = console

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the module."""
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        """Description of what the module does."""
        pass

    @abstractmethod
    async def run(self, target: str) -> None:
        """
        Execute the attack/scan against the target.
        
        Args:
            target (str): The target URL or IP.
        """
        pass
