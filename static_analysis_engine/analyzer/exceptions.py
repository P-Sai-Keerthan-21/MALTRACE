"""Exception hierarchy for the static analysis engine."""


class AnalysisError(Exception):
    """Base class for all engine errors."""


class ValidationError(AnalysisError):
    """The input file failed validation."""


class FileTooLargeError(ValidationError):
    """The input file exceeds the configured size limit."""


class ParserError(AnalysisError):
    """A format parser could not process the file."""


class RuleLoadError(AnalysisError):
    """YARA rules could not be loaded."""