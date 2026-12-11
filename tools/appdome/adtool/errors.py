"""Error type shown to the user without a traceback."""


class AdError(Exception):
    """Invalid input or unsupported sample; the CLI prints the message and exits with status 2."""
