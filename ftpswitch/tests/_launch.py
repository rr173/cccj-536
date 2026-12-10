"""Trusted entry shim so services can run under ``python -I``.

Isolated mode ignores PYTHONPATH; this shim lives in the trusted tests
directory and inserts the project root and the pyftpdlib checkout into
``sys.path`` explicitly before importing the service module.
"""

import importlib
import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TESTS_DIR)
WORKSPACE_DIR = os.path.dirname(PROJECT_DIR)

for path in (PROJECT_DIR, WORKSPACE_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

module_name = sys.argv[1]
sys.argv = [module_name] + sys.argv[2:]
module = importlib.import_module(module_name)
module.main()
