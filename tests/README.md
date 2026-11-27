# Tests

```sh
./run-tests.sh          # everything
./run-tests.sh -v       # with names
python3 -m unittest discover -s tests -t tests -k custody
```

Standard library `unittest`, no install step.

## What is covered, and why each one exists

| File | Pins |
|---|---|
| `test_custody.py` | The raw capture and its hash. The engine's central claim is that a finding can be audited back to the bytes it came from. |
| `test_queue.py` | Migrations, atomic claiming, stale recovery. A case must survive the worker dying and be resumable by a second one. |
| `test_validation.py` | What counts as a usable lead. A bad seed spends a rate limit and puts a confident line in the report. |
| `test_extractors.py` | Extractors against real response shapes, plus every extractor against degenerate input. |

Every test here corresponds to something that was broken. The docstrings say
which, because a test whose purpose is forgotten is a test somebody deletes
when it becomes inconvenient.

## The fixture rule

**No new source is merged without at least one fixture.**

`test_new_extractors_ship_with_a_fixture` enforces it. Three sources shipped
broken because the shape they were written against was not the shape the
endpoint returns:

- `xbox_profile`, where the useful fields sit a level deeper than expected
- the GHunt calendar, where `events` is an object and not the list the
  extractor walked
- `psn_profile`, written against a binary that does not exist anywhere

Ten extractors predate the rule and are listed in `WITHOUT_FIXTURES_YET`.
That list only shrinks. The count prints on every run.

## Writing a fixture

1. Run the source against a real target and keep the raw capture.
2. **Sanitise it.** Replace the target, every address, every handle and every
   identifier. Keep the SHAPE exactly: key names, nesting, nulls, empty
   lists versus missing keys. The shape is the whole point.
3. Save as `tests/fixtures/<source>__<scenario>.json`.
4. Useful scenarios: `found`, `empty`, `no_account`, `nxdomain`,
   `rate_limited`, `unexpected_shape`.

This directory is public. A real investigation never goes in it.

Do not write a fixture from memory. The `ghunt_email__profile.json` fixture
was wrong on its first attempt, invented from the docstring instead of read
from the extractor, and the suite caught it. That is the same failure the
rule exists to prevent.
