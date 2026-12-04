# Agent instructions

Notes for coding agents, and for people, working on capstat.

- Runtime is Python 3.10+ and the standard library only. Don't add runtime
  dependencies. `tshark`, `mergecap` and `sox` are external tools called
  through `subprocess`.
- One single-file CLI per domain at the repository root (`voip-triage.py`,
  `tcp-triage.py`, `dns-triage.py`). Shared helpers live in `_common.py`.
  Keep each tool readable in one sitting.
- Tests: `python3 -m pytest`. They build pcaps in `tests/pcaps.py` and run the
  real tshark; nothing is mocked. Tests that need sox skip without it.
- Lint: `ruff check .` (configuration in `pyproject.toml`).
- Never commit a capture file (pcap, pcapng) or extracted audio. Build test
  input with `tests/pcaps.py`, using documentation and private address ranges
  (RFC 5737, RFC 1918).
- When a check can't be computed, the row must say so (`UNKNOWN(...)`,
  `AUDIO-UNCHECKED(...)`), never `GOOD`. A new check comes with a test that
  fails without it.
