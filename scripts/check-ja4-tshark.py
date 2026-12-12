#!/usr/bin/env python3
"""Compare Netcap's JA4 fingerprints with tshark's `tls.handshake.ja4`.

    scripts/check-ja4-tshark.py NET_BINARY PCAP [PCAP ...]
    scripts/check-ja4-tshark.py NET_BINARY --try-pcaps          # the 20 try.netcap.io captures

Each capture is analysed with `net capture`, the TLSClientHello and
QUICClientHello records are read back with `net dump`, and every (flow, JA4)
pair is looked up among the pairs tshark prints for the same flow. A pair
Netcap reports that tshark does not is a mismatch and fails the run. Flows
only tshark fingerprints (hellos Netcap never parsed) are reported as gaps.

Connection records are checked per TCP endpoint pair, in either direction:
Connection.Ja4 must be one of tshark's values and one of the TLSClientHello
values for that pair, and must be set wherever a TLSClientHello has one
(a hello split across segments left it empty before v0.16.24).

tshark 4.2 or newer is required. The comparison is per flow, not per packet,
because tshark prints a segmented hello on its last segment.
"""
import argparse
import ipaddress
import json
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def flow(src, sport, dst, dport):
    def ip(value):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return value
    return (ip(src), int(sport), ip(dst), int(dport))


def unordered(key):
    src, sport, dst, dport = key
    return tuple(sorted(((src, sport), (dst, dport))))


def records(net, audit):
    if not audit.exists():
        return
    dump = subprocess.run([net, "dump", "-read", str(audit), "-json"],
                          capture_output=True, text=True, check=True)
    for line in dump.stdout.splitlines():
        if line.startswith("{"):
            yield json.loads(line)


def netcap_pairs(net, outdir, names=("TLSClientHello", "QUICClientHello")):
    pairs = defaultdict(set)
    for name in names:
        for rec in records(net, outdir / f"{name}.ncap.gz"):
            if rec.get("Ja4") and rec.get("SrcIP") and rec.get("DstIP"):
                pairs[flow(rec["SrcIP"], rec.get("SrcPort", 0), rec["DstIP"], rec.get("DstPort", 0))].add(rec["Ja4"])
    return pairs


def connection_ja4(net, outdir):
    """Connection.Ja4 values and all TCP Connection keys, per endpoint pair."""
    values, keys = defaultdict(set), set()
    for rec in records(net, outdir / "Connection.ncap.gz"):
        if rec.get("TransportProto") != "TCP" or not all(rec.get(f) for f in ("SrcIP", "SrcPort", "DstIP", "DstPort")):
            continue
        key = unordered(flow(rec["SrcIP"], rec["SrcPort"], rec["DstIP"], rec["DstPort"]))
        keys.add(key)
        if rec.get("Ja4"):
            values[key].add(rec["Ja4"])
    return values, keys


def tshark_pairs(tshark, pcap):
    fields = ["ip.src", "ipv6.src", "tcp.srcport", "udp.srcport",
              "ip.dst", "ipv6.dst", "tcp.dstport", "udp.dstport", "tls.handshake.ja4"]
    cmd = [tshark, "-r", str(pcap), "-Y", "tls.handshake.type == 1", "-T", "fields", "-E", "separator=|"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=300)
    pairs, tcp = defaultdict(set), defaultdict(set)
    for line in out.stdout.splitlines():
        cols = line.split("|")
        if len(cols) != len(fields):
            continue
        src_ip, src_ip6, tcp_sp, udp_sp, dst_ip, dst_ip6, tcp_dp, udp_dp, ja4 = cols
        src, dst = src_ip or src_ip6, dst_ip or dst_ip6
        sport, dport = tcp_sp or udp_sp, tcp_dp or udp_dp
        if not (src and dst and sport and dport and ja4):
            continue
        # A frame can carry several hellos; tshark joins their values with commas.
        for value in ja4.split(","):
            pairs[flow(src, sport, dst, dport)].add(value)
            if tcp_sp:
                tcp[unordered(flow(src, sport, dst, dport))].add(value)
    return pairs, tcp


def compare(pcap, net, tshark, keep):
    outdir = Path(tempfile.mkdtemp(prefix="ja4-check-"))
    try:
        run = subprocess.run([net, "capture", "-read", str(pcap), "-out", str(outdir), "-quiet", "-y",
                              "-http", "", "-dpi=false"], capture_output=True, text=True, timeout=900)
        if run.returncode not in (0, 2, 3):
            raise RuntimeError(f"Netcap could not analyse {pcap.name}: exit {run.returncode}")
        mine = netcap_pairs(net, outdir)
        hellos = defaultdict(set)
        for key, values in netcap_pairs(net, outdir, ("TLSClientHello",)).items():
            hellos[unordered(key)] |= values
        conns, conn_keys = connection_ja4(net, outdir)
        theirs, theirs_tcp = tshark_pairs(tshark, pcap)
    finally:
        if keep:
            print(f"  kept {outdir}")
        else:
            shutil.rmtree(outdir, ignore_errors=True)

    compared = mismatched = 0
    examples = []
    for key, values in mine.items():
        if key not in theirs:
            continue
        for value in values:
            compared += 1
            if value not in theirs[key]:
                mismatched += 1
                if len(examples) < 5:
                    examples.append((key, value, sorted(theirs[key])))
    gaps = sum(1 for key in theirs if key not in mine)
    extra = sum(1 for key in mine if key not in theirs)
    conn = {"compared": 0, "mismatched": 0, "disagree": 0, "missing": 0}
    for key, values in conns.items():
        for value in values:
            if key in theirs_tcp:
                conn["compared"] += 1
                if value not in theirs_tcp[key]:
                    conn["mismatched"] += 1
                    if len(examples) < 5:
                        examples.append((key, "Connection " + value, sorted(theirs_tcp[key])))
            if key in hellos and value not in hellos[key]:
                conn["disagree"] += 1
    # A Connection whose TLSClientHello has a JA4 must carry one too.
    conn["missing"] = sum(1 for key, values in hellos.items() if values and key in conn_keys and key not in conns)
    return compared, mismatched, gaps, extra, examples, conn


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("net", help="path to the net binary")
    parser.add_argument("pcaps", nargs="*", help="capture files")
    parser.add_argument("--try-pcaps", action="store_true", help="check the captures in scripts/try-pcaps.json")
    parser.add_argument("--tshark", default=shutil.which("tshark") or "tshark")
    parser.add_argument("--keep", action="store_true", help="keep the analysis output directories")
    args = parser.parse_args()

    pcaps = [Path(p) for p in args.pcaps]
    if args.try_pcaps:
        manifest = json.loads((ROOT / "scripts/try-pcaps.json").read_text())
        pcaps += [ROOT / item["path"] for item in manifest["captures"]]
    if not pcaps:
        parser.error("name at least one capture or pass --try-pcaps")

    version = subprocess.run([args.tshark, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    print(version)

    total = bad = 0
    conn_total = {"compared": 0, "mismatched": 0, "disagree": 0, "missing": 0}
    for pcap in pcaps:
        if not pcap.exists():
            parser.error(f"missing capture: {pcap}")
        compared, mismatched, gaps, extra, examples, conn = compare(pcap, args.net, args.tshark, args.keep)
        total += compared
        bad += mismatched
        for k in conn_total:
            conn_total[k] += conn[k]
        status = "ok" if mismatched == 0 and conn["mismatched"] == conn["disagree"] == conn["missing"] == 0 else "MISMATCH"
        print(f"{pcap.name}: {status} compared={compared} mismatched={mismatched} tshark-only-flows={gaps} netcap-only-flows={extra}"
              f" connection-compared={conn['compared']} connection-mismatched={conn['mismatched']}"
              f" connection-vs-hello={conn['disagree']} connection-missing={conn['missing']}")
        for key, value, wanted in examples:
            print(f"    {key} netcap={value} tshark={wanted}")
    print(f"total compared={total} mismatched={bad} connection-compared={conn_total['compared']} "
          f"connection-mismatched={conn_total['mismatched']} connection-vs-hello={conn_total['disagree']} connection-missing={conn_total['missing']}")
    failed = bad or conn_total["mismatched"] or conn_total["disagree"] or conn_total["missing"]
    return 1 if failed or total == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
