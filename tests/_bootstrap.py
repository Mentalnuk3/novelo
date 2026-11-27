"""
Make `engine/` importable from the tests.

The engine modules import each other by bare name (`import chain`,
`from seeds import Seed`) because they run with the engine directory as the
working directory. The tests live outside it, so the path goes in here once
instead of at the top of every test file.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "engine"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

if str(ENGINE) not in sys.path:
    sys.path.insert(0, str(ENGINE))
