#!/usr/bin/env bash
# Run the whole suite. No dependencies: unittest ships with Python.
#
# Deliberately not pytest. install.sh has to work on a bare VM, and the
# engine already bends over backwards to run without the caller's PATH or
# shell profile (see DIR_VENV_BIN in runner.py). A suite that needs a
# pip install first is a suite that does not get run.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m unittest discover -s tests -t tests "$@"
