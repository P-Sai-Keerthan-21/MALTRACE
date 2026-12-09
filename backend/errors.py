"""Errors raised by platform services. Their messages are safe to return to API clients."""


class PlatformError(Exception):
    status_code = 400


class InvalidRequest(PlatformError):
    status_code = 400


class NotFound(PlatformError):
    status_code = 404


class Conflict(PlatformError):
    status_code = 409


class TooLarge(PlatformError):
    status_code = 413
