# SafeEject

Shows which processes keep a macOS disk busy, closes them and ejects the disk. `safe_eject.py` is the scanner, the command line and the local server; `web/` is the dashboard. No dependencies, and it has to run on Python 3.9.

## Never on a real disk

This tool ejects real disks and closes real programs, and this folder may be on an external disk itself.

- Never run `--eject` or `--kill-all` against a real disk, and never send a POST request to a server that isn't in demo mode.
- Try the dashboard with `python3 safe_eject.py --demo --no-browser`: made-up disks and processes, no real commands. Open the full address it prints; without the part after `#` the server refuses the page.
- `--list` and `--scan` only read.

## Tests

```bash
python3 -m unittest discover tests/
node tests/test_app.js
```

Every command, signal and disk lookup is mocked (`IsolatedTestCase`). Keep it that way in new tests.

## Rules

- A failed or partial scan is never shown as a free disk, and an unmounted disk is never called ejected.
- The page only says that a cable can be unplugged while the disk list confirms that no disk was connected since the eject.
- Everything under `/api/` except `/api/status` needs the token of the launch. No endpoint may return it.
- Text from a scan (names, paths) goes through `escapeHtml` before it reaches the page.
- When behavior changes, update `README.md` in the same commit.

## Release

Only when the owner asks: raise `__version__`, push the tag `v<version>`, run `scripts/update-formula.sh <version>` and commit the formula.
