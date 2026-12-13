"""bootscope: boot and crash log analyzer for Android ROM and kernel maintainers."""

__version__ = "0.1.0"

from .engine import AnalysisResult, analyze, analyze_text  # noqa: E402
from .models import Finding, LogLine, Severity  # noqa: E402

__all__ = ["analyze", "analyze_text", "AnalysisResult", "Finding", "LogLine", "Severity", "__version__"]
