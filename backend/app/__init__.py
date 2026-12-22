"""WebGuard backend foundation."""
import sys

# The pinned dependencies need Python 3.11 or newer (for example
# soupsieve 4.1.6 requires >=3.11.5 and Pillow 13 requires >=3.11), and
# 3.13 is the tested/recommended version. Fail with instructions a
# student can act on instead of a dependency or import traceback.
if sys.version_info < (3, 11):
    raise SystemExit(
        "WebGuard needs Python 3.11 or newer (3.13 is recommended and "
        f"tested); this interpreter is Python "
        f"{sys.version_info.major}.{sys.version_info.minor}. "
        "Install Python 3.13 from https://www.python.org/downloads/windows/ "
        "(keep your existing Python), then in the backend folder delete the "
        "old environment and recreate it:\n"
        "  rm -rf .venv\n"
        "  py -3.13 -m venv .venv\n"
        "  source .venv/Scripts/activate\n"
        "  python -m pip install -r requirements-dev.txt"
    )
