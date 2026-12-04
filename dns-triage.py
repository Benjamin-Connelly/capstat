#!/usr/bin/env python3
"""dns-pcap-triage — diagnose DNS-layer pathologies from pcap files.

Third citizen in the capstat suite. Targets the failures that surface to users
as "the site won't load" or "the app times out" while the network path itself
is fine — the name resolution underneath is broken or slow.

Diagnoses are emitted per querying client (DNS "source"):
  NO-RESPONSE(N)            N queries from this client got no matching response
  SLOW-RESOLUTION(Xms)      slowest answered query exceeded the latency cutoff
  NXDOMAIN-SPIKE(X%)        share of responses that were NXDOMAIN
  SERVFAIL(X%)              share of responses that were SERVFAIL (recursion
                            failures upstream)
  SHORT-TTL(N)              N answers carried TTL 0 (cache thrashing)
  RECURSION-DESIRED-DENIED(N)  N responses had RD set but RA cleared (the
                            resolver declined to recurse)
  TRUNCATED-NO-RETRY(N)     N truncated (TC=1) UDP responses with no observed
                            TCP retry for the same name (answer effectively
                            lost): no TCP query for the same question to the
                            same server within 10 s of the truncated reply.
  RETRIES(N)                N repeat attempts of transactions (first try lost);
                            shown for any query answered only after a retry,
                            else from --no-response-min repeats
  UNMATCHED-REPLIES(N)      N replies matching no query (wrong server or port,
                            spoofing, or the query predates the capture)
  FORMERR(N) / REFUSED(N)   N replies with that rcode
  UNKNOWN(incomplete:N)     N messages could not be examined (fields that
                            don't line up, such as a questionless message
                            among several in one TCP segment)

EDNS-DROP from the roadmap is folded into NO-RESPONSE: an oversized EDNS query
silently dropped at an MTU boundary presents as a query with no response, which
NO-RESPONSE already catches. A dedicated tag would need MTU correlation that a
single capture can't supply reliably.

Query↔response pairing is by address family, both addresses and ports,
transport, transaction id and the full question (name, type, class). A reply
that matches no query is counted as UNMATCHED-REPLIES; a questionless error
reply (FORMERR) is matched on the server, ID and ports. Repeat attempts of a
transaction are RETRIES, not NO-RESPONSE. Response latency uses tshark's own
`dns.time`, except that a transaction answered after a retry is timed from its
first attempt: that wait is what the user saw.

Usage:
  ./dns-triage.py capture.pcap
  ./dns-triage.py capture.pcap --slow-ms 250 --min-queries 1
"""
import argparse
import shutil
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from _common import AGG, flag, note_incomplete, print_footer, tshark_fields, values

FIELDS = [
    "frame.time_epoch",       # 0
    "ip.src",                 # 1
    "ip.dst",                 # 2
    "ipv6.src",               # 3
    "ipv6.dst",               # 4
    "udp.srcport",            # 5
    "udp.dstport",            # 6
    "tcp.srcport",            # 7  non-empty => DNS-over-TCP packet
    "tcp.dstport",            # 8
    "dns.id",                 # 9
    "dns.flags.response",     # 10 True=response, False=query
    "dns.flags.rcode",        # 11 int on responses, empty on queries
    "dns.flags.truncated",    # 12
    "dns.flags.recdesired",   # 13
    "dns.flags.recavail",     # 14
    "dns.qry.name",           # 15
    "dns.qry.type",           # 16
    "dns.qry.class",          # 17
    "dns.count.queries",      # 18 0 on a questionless (FORMERR) reply
    "dns.resp.ttl",           # 19 one per answer record
    "dns.time",               # 20 response latency seconds (responses only)
    "dns.count.answers",      # 21 \
    "dns.count.auth_rr",      # 22  } record counts: split TTLs per message
    "dns.count.add_rr",       # 23 /
    "tcp.stream",             # 24 TCP connection: part of the transaction key
]
(I_TIME, I_SIP, I_DIP, I_SIP6, I_DIP6, I_USPORT, I_UDPORT, I_TSPORT, I_TDPORT,
 I_ID, I_RESP, I_RCODE, I_TC, I_RD, I_RA, I_QNAME, I_QTYPE, I_QCLASS, I_QDCOUNT,
 I_TTL, I_DNSTIME, I_ANCOUNT, I_NSCOUNT, I_ARCOUNT, I_TSTREAM) = range(len(FIELDS))
# Everything but the frame time may repeat: addresses and ports in a tunnel
# (the last occurrence is the inner header), message fields when one TCP
# segment carries several DNS messages. `_messages()` splits them back out.
MULTI = frozenset(FIELDS[1:])
_ADDR_PORT = (I_SIP, I_DIP, I_SIP6, I_DIP6, I_USPORT, I_UDPORT, I_TSPORT, I_TDPORT,
              I_TSTREAM)
_MSG = (I_ID, I_RESP, I_RCODE, I_TC, I_RD, I_RA, I_QNAME, I_QTYPE, I_QCLASS, I_QDCOUNT,
        I_DNSTIME, I_ANCOUNT, I_NSCOUNT, I_ARCOUNT)
# ICMP errors quote the packet they reject; tshark dissects the quoted DNS.
DISPLAY_FILTER = "dns and not icmp and not icmpv6"

RCODE_FORMERR = "1"
RCODE_SERVFAIL = "2"
RCODE_NXDOMAIN = "3"
RCODE_REFUSED = "5"
TC_RETRY_WINDOW_S = 10.0   # a TCP retry after truncation must follow within this


@dataclass
class Thresholds:
    min_queries: int = 5
    no_response_min: int = 2
    slow_ms: float = 500.0
    nxdomain_pct: float = 25.0
    nxdomain_min: int = 2
    servfail_pct: float = 10.0


@dataclass
class Txn:
    """One DNS transaction: a question under one ID to one server on one
    (client port, server port, transport) path, plus its retries on that
    path. The same ID and question on another port or transport is another
    transaction; a reply must arrive on the transaction's path."""
    paths: set = field(default_factory=set)
    attempts: int = 0
    answered: bool = False
    t_first: float | None = None  # time of the first attempt
    t_last: float | None = None   # time of the latest attempt


@dataclass
class Client:
    """Per-source DNS accumulator (source = the host issuing queries)."""
    queries: int = 0
    responses: int = 0
    nxdomain: int = 0
    servfail: int = 0
    formerr: int = 0
    refused: int = 0
    short_ttl: int = 0
    rd_denied: int = 0
    slow_count: int = 0
    slow_max_ms: float = 0.0
    unanswered: int = 0          # transactions with no reply (set by finish())
    retries: int = 0             # repeat attempts of a transaction
    answered_after_retry: int = 0  # transactions answered only after a retry
    unmatched_replies: int = 0   # replies matching no query from this client
    incomplete: int = 0          # DNS messages tshark_fields set aside
    # (server, question) -> transactions, latest last
    txns: dict = field(default_factory=lambda: defaultdict(list))
    # [server, question, time, retried] per truncated UDP reply
    truncated: list = field(default_factory=list)

    @property
    def no_response(self) -> int:
        return self.unanswered

    @property
    def truncated_no_retry(self) -> int:
        return sum(1 for tr in self.truncated if not tr[3])

    def finish(self) -> None:
        all_txns = [t for ts in self.txns.values() for t in ts]
        self.unanswered = sum(1 for t in all_txns if not t.answered)
        self.retries = sum(t.attempts - 1 for t in all_txns if t.attempts > 1)
        self.answered_after_retry = sum(1 for t in all_txns if t.answered and t.attempts > 1)


def _ttl_has_zero(ttl_field: str) -> bool:
    toks = ttl_field.replace(AGG, ",").split(",")
    return any(tok.strip() == "0" for tok in toks if tok.strip())


def _endpoints(row: list[str]) -> tuple[str, str, str, str, str]:
    """(src, dst, sport, dport, transport) with the address family kept in
    the address string, so IPv4 and IPv6 never collide."""
    tcp = row[I_TSPORT] != ""
    sport, dport = (row[I_TSPORT], row[I_TDPORT]) if tcp else (row[I_USPORT], row[I_UDPORT])
    return (row[I_SIP] or row[I_SIP6], row[I_DIP] or row[I_DIP6], sport, dport,
            "tcp" if tcp else "udp")


def _conn(row: list[str]) -> str:
    """The TCP connection a message rode on ("" for UDP): a reply on a new
    connection never answers a query left unanswered on an earlier one."""
    return row[I_TSTREAM] if len(row) > I_TSTREAM and row[I_TSPORT] else ""


def _question(row: list[str]) -> tuple[str, str, str] | None:
    if row[I_QDCOUNT].strip() == "0" or not row[I_QNAME]:
        return None
    return (row[I_QNAME].lower().rstrip("."), row[I_QTYPE], row[I_QCLASS])


def _query(c: Client, row: list[str], t: float | None) -> None:
    src, dst, sport, dport, proto = _endpoints(row)
    q = _question(row)
    c.queries += 1
    txns = c.txns[(dst, row[I_ID], q)]
    path = (sport, dport, proto, _conn(row))
    txn = next((x for x in reversed(txns) if path in x.paths and not x.answered), None)
    if txn is None:
        txn = Txn(paths={path})
        txns.append(txn)
    txn.attempts += 1
    if txn.t_first is None:
        txn.t_first = t
    txn.t_last = t
    if proto == "tcp" and t is not None:
        # The fallback for a truncated reply: same server, same full
        # question, over TCP, soon after the truncation.
        for tr in c.truncated:
            if not tr[3] and tr[0] == dst and tr[1] == q and 0 <= t - tr[2] <= TC_RETRY_WINDOW_S:
                tr[3] = True
                break


def _match(c: Client, row: list[str]) -> Txn | None:
    src, dst, sport, dport, proto = _endpoints(row)
    path = (dport, sport, proto, _conn(row))
    q = _question(row)
    if q is not None:
        cands = c.txns.get((src, row[I_ID], q), [])
    else:
        # A FORMERR (or similar) reply may carry no question: the server,
        # ID and ports still identify the query.
        cands = [t for (srv, tid, _q), ts in c.txns.items()
                 if srv == src and tid == row[I_ID] for t in ts]
    for txn in reversed(cands):
        if path in txn.paths and not txn.answered:
            return txn
    for txn in reversed(cands):
        if path in txn.paths:
            return txn
    return None


def _response(c: Client, row: list[str], t: float | None) -> None:
    txn = _match(c, row)
    if txn is None:
        c.unmatched_replies += 1
        return
    if txn.answered:
        return                     # a duplicate reply to an answered query
    txn.answered = True
    c.responses += 1
    rcode = row[I_RCODE].strip()
    if rcode == RCODE_NXDOMAIN:
        c.nxdomain += 1
    elif rcode == RCODE_SERVFAIL:
        c.servfail += 1
    elif rcode == RCODE_FORMERR:
        c.formerr += 1
    elif rcode == RCODE_REFUSED:
        c.refused += 1
    if _ttl_has_zero(row[I_TTL]):
        c.short_ttl += 1
    # RD set but RA cleared: resolver declined recursion.
    if flag(row[I_RD]) and not flag(row[I_RA]):
        c.rd_denied += 1
    src, _dst, _sp, _dp, proto = _endpoints(row)
    if flag(row[I_TC]) and proto == "udp" and t is not None:
        c.truncated.append([src, _question(row), t, False])
    try:
        dns_ms = float(row[I_DNSTIME]) * 1000.0
    except ValueError:
        dns_ms = None
    if dns_ms is None and t is not None and txn.t_last is not None:
        dns_ms = (t - txn.t_last) * 1000.0     # tshark left dns.time empty
    if txn.attempts > 1 and t is not None and txn.t_first is not None:
        # Answered after a retry: the wait runs from the first attempt.
        dns_ms = max(dns_ms or 0.0, (t - txn.t_first) * 1000.0)
    if dns_ms is not None and dns_ms > 0:
        c.slow_max_ms = max(c.slow_max_ms, dns_ms)
        c.slow_count += 1


def _messages(parts: list[str]) -> list[list[str]] | None:
    """One row per DNS message in a packet, with the innermost address and
    port of a tunnelled packet. None when the message fields don't line up
    (a questionless message among several, mixed address families)."""
    parts = list(parts) + [""] * (len(FIELDS) - len(parts))
    base = list(parts)
    v4 = values(parts[I_SIP]) or values(parts[I_DIP])
    v6 = values(parts[I_SIP6]) or values(parts[I_DIP6])
    if v4 and v6:
        return None
    for i in _ADDR_PORT:
        vs = values(parts[i])
        base[i] = vs[-1] if vs else ""
    k = max(len(values(parts[I_ID])), 1)
    cols = {}
    for i in _MSG:
        vs = values(parts[i])
        if len(vs) == k:
            cols[i] = vs
        elif not vs or i == I_DNSTIME:     # latency then comes from our own match
            cols[i] = [""] * k
        else:
            return None
    ttls = values(parts[I_TTL])
    if k == 1:
        per_ttl = [AGG.join(ttls)]
    else:
        try:
            rr = [sum(int(cols[i][m] or 0) for i in (I_ANCOUNT, I_NSCOUNT, I_ARCOUNT))
                  for m in range(k)]
        except ValueError:
            return None
        if sum(rr) == len(ttls):
            cuts = [sum(rr[:m]) for m in range(k + 1)]
            per_ttl = [AGG.join(ttls[cuts[m]:cuts[m + 1]]) for m in range(k)]
        elif "0" in ttls:
            return None                    # a TTL 0 that can't be placed
        else:
            per_ttl = [""] * k
    out = []
    for m in range(k):
        row = list(base)
        for i in _MSG:
            row[i] = cols[i][m]
        row[I_TTL] = per_ttl[m]
        out.append(row)
    return out


def parse_packets(rows: list[list[str]], pcap: Path | None = None) -> dict[str, Client]:
    """Pair queries and replies per client. A reply answers a query only when
    the family, both addresses and ports, the transport, the ID and the
    question all match; anything else is an unmatched reply. Several messages
    in one TCP segment are split apart; tunnelled packets are read by their
    inner header. Messages that still can't be read are UNKNOWN(incomplete) on
    their client's row, or an INCOMPLETE footer line when no client is clear."""
    clients: dict[str, Client] = defaultdict(Client)
    lost = 0
    for parts in list(rows) + list(getattr(rows, "incomplete", [])):
        msgs = _messages(parts) if parts else None
        if msgs is None:
            lost += _set_aside(clients, parts)
            continue
        for row in msgs:
            try:
                t = float(row[I_TIME])
            except ValueError:
                t = None
            src, dst = row[I_SIP] or row[I_SIP6], row[I_DIP] or row[I_DIP6]
            if flag(row[I_RESP]):
                _response(clients[dst], row, t)
            else:
                _query(clients[src], row, t)
    if lost:
        note_incomplete(f"{pcap or 'capture'}: {lost} DNS message(s) could not be read "
                        f"or tied to a client and are not analysed")
    for c in clients.values():
        c.finish()
    return clients


def _set_aside(clients: dict[str, Client], parts: list[str] | None) -> int:
    """Charge an unreadable packet to its querier when the direction is
    unambiguous (its row then says UNKNOWN(incomplete)). Returns how many
    messages could not be charged to anyone."""
    if not parts:
        return 1
    src = (values(parts[I_SIP]) or values(parts[I_SIP6]) or [""])[-1]
    dst = (values(parts[I_DIP]) or values(parts[I_DIP6]) or [""])[-1]
    dirs = {flag(v) for v in values(parts[I_RESP])}
    n = max(len(values(parts[I_ID])), 1)
    if dirs == {False} and src:
        clients[src].queries += n
        clients[src].incomplete += n
    elif dirs == {True} and dst:
        clients[dst].incomplete += n
    else:
        return n
    return 0


def diagnose(c: Client, cfg: Thresholds) -> list[str]:
    issues: list[str] = []

    nr = c.no_response
    if nr >= cfg.no_response_min:
        issues.append(f"NO-RESPONSE({nr})")
    if c.retries >= cfg.no_response_min or c.answered_after_retry:
        issues.append(f"RETRIES({c.retries})")
    if c.unmatched_replies:
        issues.append(f"UNMATCHED-REPLIES({c.unmatched_replies})")

    if c.slow_max_ms > cfg.slow_ms:
        issues.append(f"SLOW-RESOLUTION({c.slow_max_ms:.0f}ms)")

    if c.responses:
        nx_pct = c.nxdomain / c.responses * 100
        if c.nxdomain >= cfg.nxdomain_min and nx_pct > cfg.nxdomain_pct:
            issues.append(f"NXDOMAIN-SPIKE({nx_pct:.0f}%)")
        sf_pct = c.servfail / c.responses * 100
        if c.servfail >= 1 and sf_pct > cfg.servfail_pct:
            issues.append(f"SERVFAIL({sf_pct:.0f}%)")
    if c.formerr:
        issues.append(f"FORMERR({c.formerr})")
    if c.refused:
        issues.append(f"REFUSED({c.refused})")

    if c.short_ttl > 0:
        issues.append(f"SHORT-TTL({c.short_ttl})")
    if c.rd_denied > 0:
        issues.append(f"RECURSION-DESIRED-DENIED({c.rd_denied})")
    tnr = c.truncated_no_retry
    if tnr > 0:
        issues.append(f"TRUNCATED-NO-RETRY({tnr})")
    if c.incomplete:
        issues.append(f"UNKNOWN(incomplete:{c.incomplete})")

    return issues


def triage_pcap(pcap: Path, cfg: Thresholds, summary: dict[str, int],
                header: str | None, skipped: list[int] | None = None) -> int:
    rows = tshark_fields(pcap, FIELDS, display_filter=DISPLAY_FILTER, multi=MULTI)
    clients = parse_packets(rows, pcap)

    evaluated = 0
    for client_ip, c in sorted(clients.items()):
        if c.queries < cfg.min_queries:
            if skipped is not None:
                skipped[0] += 1
            continue
        if evaluated == 0 and header:
            print(header)
        evaluated += 1

        issues = diagnose(c, cfg)
        verdict = ",".join(issues) if issues else "GOOD"
        summary[verdict] += 1
        slow_str = f"{c.slow_max_ms:.0f}" if c.slow_max_ms else "-"
        print(
            f"{client_ip:>18} "
            f"{c.queries:>5} "
            f"{c.responses:>5} "
            f"{c.no_response:>5} "
            f"{c.nxdomain:>5} "
            f"{c.servfail:>5} "
            f"{slow_str:>7}  "
            f"{verdict}"
        )
    return evaluated


def main() -> None:
    ap = argparse.ArgumentParser(
        description="DNS pcap triage — detect no-response, slow resolution, "
                    "NXDOMAIN/SERVFAIL spikes, TTL-0 churn and truncation per "
                    "querying client.")
    ap.add_argument("pcaps", type=Path, nargs="+", help="one or more pcap files")
    ap.add_argument("--min-queries", type=int, default=Thresholds.min_queries,
                    help="skip clients with fewer queries "
                         f"(default {Thresholds.min_queries})")
    ap.add_argument("--no-response-min", type=int,
                    default=Thresholds.no_response_min,
                    help="unanswered-query count to flag "
                         f"(default {Thresholds.no_response_min})")
    ap.add_argument("--slow-ms", type=float, default=Thresholds.slow_ms,
                    help="response latency ms to flag slow resolution "
                         f"(default {Thresholds.slow_ms})")
    ap.add_argument("--nxdomain-pct", type=float,
                    default=Thresholds.nxdomain_pct,
                    help="NXDOMAIN %% of responses to flag a spike "
                         f"(default {Thresholds.nxdomain_pct})")
    ap.add_argument("--servfail-pct", type=float,
                    default=Thresholds.servfail_pct,
                    help="SERVFAIL %% of responses to flag "
                         f"(default {Thresholds.servfail_pct})")
    args = ap.parse_args()

    if not shutil.which("tshark"):
        sys.exit("tshark not on PATH")
    for p in args.pcaps:
        if not p.is_file():
            sys.exit(f"pcap not readable: {p}")

    cfg = Thresholds(
        min_queries=args.min_queries,
        no_response_min=args.no_response_min,
        slow_ms=args.slow_ms,
        nxdomain_pct=args.nxdomain_pct,
        servfail_pct=args.servfail_pct,
    )

    hdr = (f"{'client':>18} {'qry':>5} {'resp':>5} {'norsp':>5} "
           f"{'nxdom':>5} {'svfl':>5} {'slowms':>7}  diagnoses")
    multi = len(args.pcaps) > 1

    summary: dict[str, int] = defaultdict(int)
    skipped = [0]
    total = 0
    header_done = False
    for pcap in args.pcaps:
        group_header = None
        if not header_done:
            group_header = hdr + "\n" + "-" * len(hdr)
        if multi:
            file_line = f"=== {pcap.name} ==="
            group_header = (group_header + "\n" + file_line
                            if group_header else file_line)
        n = triage_pcap(pcap, cfg, summary, group_header, skipped)
        if n > 0:
            header_done = True
        total += n

    print()
    print_footer(summary, "client", f"=== {total} client(s) ≥{cfg.min_queries} queries "
                 f"across {len(args.pcaps)} pcap(s) ===")
    if skipped[0]:
        print(f"  {skipped[0]} client(s) below --min-queries={cfg.min_queries} NOT analysed")
    if total == 0:
        print(f"\n[*] No clients met --min-queries={cfg.min_queries}. "
              f"Lower it for short captures.", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
