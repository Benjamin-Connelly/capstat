"""Shared helpers for the capstat triage suite.

Kept deliberately small — only genuinely cross-tool primitives live here.
Each tool stays a single-file CLI; this module holds the pieces every tool
would otherwise re-implement (endpoint classification, the tshark field-dump
wrapper with its AppArmor failure hint).
"""
import ipaddress
import subprocess
import sys
from pathlib import Path

# Every CLI imports this module before defining anything, so this guard runs
# before any 3.10-only syntax (PEP 604 `X | None` in signatures) is evaluated.
if sys.version_info < (3, 10):  # noqa: UP036 - the guard is the point
    sys.exit("capstat needs Python 3.10+ (this is {}.{}). On macOS /usr/bin/python3 is "
             "too old: install Python from python.org or Homebrew.".format(*sys.version_info[:2]))


def is_private(ip: str) -> bool:
    """True if `ip` parses as an RFC-1918 / private address. Malformed or
    empty input is treated as public (False) rather than raising, so callers
    can pass raw tshark field values without pre-validation."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# tshark -T fields output: unit separator between columns, record separator
# between repeated occurrences of one field. Neither can appear in a value:
# tshark escapes control characters in strings (a DNS label holding 0x1f
# prints as "\\037"), whereas "|" and "," are legal in DNS names.
SEP = "\x1f"
AGG = "\x1e"


# Run-wide record of anything that left the analysis incomplete (a truncated
# capture, rows no tool could parse). The footer prints every entry on stdout
# and then never says GOOD.
INCOMPLETE: list[str] = []


def note_incomplete(msg: str) -> None:
    """Record `msg` for the footer (once) and echo it on stderr."""
    if msg not in INCOMPLETE:
        INCOMPLETE.append(msg)
        print(f"[!] {msg}", file=sys.stderr)


class TsharkError(RuntimeError):
    """tshark failed and the caller asked to handle it (fatal=False)."""


class FieldRows(list):
    """Rows that parsed cleanly, plus `incomplete`: rows set aside because a
    column count was wrong or a single-valued field repeated (several DNS
    messages in one TCP segment, tunnelled IP). Each incomplete entry is the
    raw column list, or None when the columns could not be split at all."""

    def __init__(self):
        super().__init__()
        self.incomplete: list[list[str] | None] = []


def values(field_value: str) -> list[str]:
    """Every occurrence of a field that may repeat within one packet."""
    return [v for v in field_value.split(AGG) if v != ""]


def tshark_fields(
    pcap: Path,
    fields: list[str],
    *,
    display_filter: str | None = None,
    extra_opts: list[str] | None = None,
    multi: set[str] | frozenset[str] = frozenset(),
    fatal: bool = True,
) -> FieldRows:
    """Run `tshark -T fields` over `pcap` and return one list-of-columns per
    packet. Columns line up positionally with `fields`; missing values are the
    empty string. Fields named in `multi` may repeat (split them with
    `values()`); any other field that repeats sets the row aside in
    `.incomplete` instead of being read as one value. With fatal=False a
    tshark failure raises TsharkError instead of exiting. Boolean fields come back
    as "True"/"False" (or "1"/"0"); see `truthy()`/`flag()`.
    """
    cmd = ["tshark", "-r", str(pcap), "-n", "-T", "fields", "-E", f"separator={SEP}",
           "-E", f"aggregator={AGG}", "-E", "occurrence=a", "-E", "quote=n"]
    if extra_opts:
        cmd[4:4] = extra_opts
    if display_filter:
        cmd += ["-Y", display_filter]
    for f in fields:
        cmd += ["-e", f]
    stdout = run_tshark(cmd, pcap, fatal=fatal)
    n = len(fields)
    single = [i for i, f in enumerate(fields) if f not in multi]
    rows = FieldRows()
    for ln in stdout.split("\n"):
        if ln == "":
            continue
        parts = ln.split(SEP)
        if len(parts) != n:
            rows.incomplete.append(None)
        elif any(AGG in parts[i] for i in single):
            rows.incomplete.append(parts)
        else:
            rows.append(parts)
    return rows


def run_tshark(cmd: list[str], pcap: Path, fatal: bool = True) -> str:
    """Run a tshark command and return its stdout. A capture that was cut
    short mid-packet (tcpdump killed, disk full, copied while still being
    written) still yields every packet before the cut: warn and use them.
    Any other failure exits with tshark's own stderr; AppArmor on Ubuntu
    commonly blocks tshark from reading ~/Downloads/, hence the hint."""
    res = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if res.returncode == 0:
        return res.stdout
    if "cut short in the middle of a packet" in res.stderr:
        note_incomplete(f"{pcap}: capture is cut short (truncated last packet); "
                        f"only the packets before the cut are analysed")
        return res.stdout
    if not fatal:
        raise TsharkError(f"tshark failed on {pcap} (exit {res.returncode}): "
                          f"{res.stderr.strip()[:200] or '<no stderr>'}")
    sys.exit(
        f"tshark failed on {pcap} (exit {res.returncode}):\n"
        f"  {res.stderr.strip() or '<no stderr>'}\n"
        f"hint: if this says 'You don't have permission to read', the pcap "
        f"is in a path AppArmor blocks tshark from — copy/move it to /tmp/ "
        f"or this repo's captures/ dir and retry."
    )


def truthy(value: str) -> bool:
    """tshark expert-analysis field → bool. These emit "1" (or "1,1,…" when
    the field repeats within a packet) when set, empty when not."""
    return value.strip() != ""


def flag(value: str) -> bool:
    """tshark boolean field (tcp.flags.*) → bool. tshark 4.x prints
    "True"/"False"; older builds print "1"/"0". Accept both so a version
    difference cannot silently turn every flag off."""
    return value.strip().lower() in ("true", "1")


# --------------------------------------------------------------------------- #
# verdicts and the footer                                                     #
# --------------------------------------------------------------------------- #

# Tags that mean "the tool could not tell", not "something is wrong".
UNSURE_TAGS = ("UNKNOWN", "AUDIO-UNCHECKED")


def split_tags(verdict: str) -> list[str]:
    """'A(x,y),B' -> ['A(x,y)', 'B']: commas inside parentheses stay put."""
    tags, depth, cur = [], 0, ""
    for ch in verdict:
        if ch == "," and depth == 0:
            tags.append(cur)
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    if cur:
        tags.append(cur)
    return tags


def verdict_class(verdict: str) -> str:
    """GOOD, PROBLEM (any tag that is not an unsure tag) or UNSURE."""
    if verdict == "GOOD":
        return "GOOD"
    heads = [t.split("(")[0] for t in split_tags(verdict)]
    return "UNSURE" if all(h in UNSURE_TAGS for h in heads) else "PROBLEM"


def print_footer(summary: dict[str, int], noun: str, header: str,
                 investigate: tuple[str, tuple[str, ...]] | None = None,
                 quiet: tuple[str, ...] = ()) -> None:
    """Footer derived from the per-row verdicts (`summary` maps each printed
    verdict string to how many rows printed it). It never says GOOD for a
    row that carried an UNKNOWN or AUDIO-UNCHECKED tag, and never says GOOD
    at all when the run lost data (see `note_incomplete`): it says INCOMPLETE
    and lists what was lost. With `investigate` = (label, tag prefixes) the
    headline also splits the rows with findings into those carrying such a
    tag and those whose only findings are `quiet` tags."""
    cls = {"GOOD": 0, "PROBLEM": 0, "UNSURE": 0}
    n_inv = n_quiet = 0
    tags: dict[str, int] = {}
    for verdict, n in summary.items():
        cls[verdict_class(verdict)] += n
        heads = [t.split("(")[0] for t in split_tags(verdict)]
        if investigate and verdict_class(verdict) == "PROBLEM":
            if any(h.startswith(investigate[1]) for h in heads):
                n_inv += n
            elif all(h in quiet or h in UNSURE_TAGS for h in heads):
                n_quiet += n
        for t in split_tags(verdict):
            head = t.split("(")[0]
            tags[head] = tags.get(head, 0) + n
    total = sum(cls.values())
    found = f"{cls['PROBLEM']} with findings"
    if investigate and cls["PROBLEM"]:
        found += f" ({n_inv} with {investigate[0]} findings, {n_quiet} {'/'.join(quiet)} only)"
    print(header)
    if INCOMPLETE:
        print(f"=== INCOMPLETE run, {total} {noun}(s): {cls['GOOD']} with no problem in the "
              f"data read, {found}, {cls['UNSURE']} can't tell ===")
        for msg in INCOMPLETE:
            print(f"  INCOMPLETE: {msg}")
    else:
        print(f"=== {total} {noun}(s): {cls['GOOD']} GOOD, {found}, "
              f"{cls['UNSURE']} can't tell (UNKNOWN or AUDIO-UNCHECKED only) ===")
    for tag, n in sorted(tags.items(), key=lambda kv: (-kv[1], kv[0])):
        if tag == "GOOD" and INCOMPLETE:
            tag = "no problem in data read"
        print(f"  {tag:<26} {n}")
