import os

# Settings are read at import, so set the environment before any test file loads.
os.environ.setdefault("ENVIRONMENT", "test")
