"""One UTC constant that also works on Python 3.10.

``datetime.UTC`` was added in Python 3.11. The rest of the code imports
UTC from here so an older interpreter fails with the clear version
message in ``app/__init__.py`` instead of an ImportError traceback.
"""
try:
    from datetime import UTC
except ImportError:  # Python 3.10 and older
    from datetime import timezone

    UTC = timezone.utc
