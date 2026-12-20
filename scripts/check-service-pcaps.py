#!/usr/bin/env python3
"""Replay captures through `net capture --service` exactly as try.netcap.io runs.

Stages each capture under its try name in a fresh data directory, starts the
service with docker/service/entrypoint.sh's flags, waits until every preloaded
session is finished and fails unless all complete. `net mcp --pcap` is not a
substitute: it runs local mode with different analysis settings.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# docker/service/entrypoint.sh defaults.
TRY_ARGS = ["-dpi=true", "-service-max-file-size", "104857600", "-service-max-per-hour", "10",
            "-service-expiry", "60", "-service-cleanup", "10"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get(url):
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.load(response)


def stage(captures, pcaps):
    pcaps.mkdir(parents=True)
    for capture in captures:
        target = pcaps / capture["name"]
        try:
            os.link(capture["source"], target)
        except OSError:
            shutil.copy2(capture["source"], target)


def write_webui_capture(path, host, suffix, partial=False):
    """A synthetic HTTP download with distinct IPs, MACs and URI per capture."""
    client = (bytes((192, 0, 2, suffix)), bytes((2, 0, 0, 0, 0, suffix)), 12000)
    server = (bytes((198, 51, 100, suffix)), bytes((2, 0, 0, 0, 1, suffix)), 80)
    request = f"GET /{host}.txt HTTP/1.1\r\nHost: {host}.test\r\nConnection: close\r\n\r\n".encode()
    body = f"Synthetic Netcap fixture for {host}.\n".encode()
    response = (f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                f"Content-Disposition: attachment; filename={host}.txt\r\nConnection: close\r\n\r\n").encode() + body
    frames = []

    def checksum(data):
        if len(data) % 2:
            data += b"\0"
        total = sum(word for (word,) in struct.iter_unpack("!H", data))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (~total) & 0xFFFF

    def emit(source, destination, seq, ack, flags, data=b""):
        src_ip, src_mac, src_port = source
        dst_ip, dst_mac, dst_port = destination
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(data), len(frames), 0, 64, 6, 0, src_ip, dst_ip)
        tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, 0x50, flags, 4096, 0, 0)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        pseudo_header = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp) + len(data))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo_header + tcp + data)) + tcp[18:]
        frames.append(dst_mac + src_mac + b"\x08\x00" + ip + tcp + data)

    c, s = 101, 501
    emit(client, server, c - 1, 0, 0x02)
    emit(server, client, s - 1, c, 0x12)
    emit(client, server, c, s, 0x10)
    emit(client, server, c, s, 0x18, request)
    c += len(request)
    emit(server, client, s, c, 0x18, response)
    s += len(response)
    emit(server, client, s, c, 0x11)
    emit(client, server, c, s + 1, 0x11)
    emit(server, client, s + 1, c + 1, 0x10)
    if partial:
        frames.append(b"\0" * 8)  # short Ethernet frame; good records still usable

    with path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", 1700000000, 1000 * i, len(frame), len(frame)))
            f.write(frame)


def stop_service(service):
    # Capture helpers can outlive the leader when it exits unexpectedly.
    for sig, timeout in ((signal.SIGTERM, 35), (signal.SIGKILL, 5)):
        try:
            os.killpg(service.pid, sig)
        except ProcessLookupError:
            service.wait()
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            service.poll()
            try:
                os.killpg(service.pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
    raise RuntimeError("owned capture service process group did not stop")


def check_mcp_parity(base, token, rows):
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
               "Content-Type": "application/json"}

    def send(method, params=None, number=None):
        body = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if number is not None:
            body["id"] = number
        request = urllib.request.Request(base + "/mcp", json.dumps(body).encode(), headers)
        with urllib.request.urlopen(request, timeout=30) as response:
            if sid := response.headers.get("Mcp-Session-Id"):
                headers["Mcp-Session-Id"] = sid
            if number is None:
                return None
            if response.headers.get_content_type() == "text/event-stream":
                for line in response:
                    if line.startswith(b"data: ") and (message := json.loads(line[6:])).get("id") == number:
                        break
                else:
                    raise ValueError(f"no response to {method}")
            else:
                message = json.load(response)
            if message.get("error") or message.get("result", {}).get("isError"):
                raise ValueError(f"MCP {method} failed")
            return message["result"]

    init = send("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                               "clientInfo": {"name": "netcap-showcase-gate", "version": "1"}}, 1)
    headers["MCP-Protocol-Version"] = init["protocolVersion"]
    send("notifications/initialized")
    for i, name in enumerate(("Brazil-malspam-pushes-Banload.pcap", "WannaCry-ransomware-using-EnternalBlue-exploit.pcap",
                              "snort.log.1426118407.pcap"), start=1):
        sid = rows[name]["sessionId"]
        for j, (tool, path, key) in enumerate((("get_analysis_config", "config", "detectionRulePack"),
                                                ("get_alert_stats", "alerts/stats", "byRule"))):
            raw = send("tools/call", {"name": tool, "arguments": {"session_id": sid}}, 2*i + j)
            result = raw.get("structuredContent") or json.loads(raw["content"][0]["text"])
            web = get(f"{base}/api/{path}?" + urllib.parse.urlencode({"sessionId": sid}))
            if result.get(key) != web[key] or (path == "config" and result.get("admittedSettings") != web["admittedSettings"]):
                raise ValueError(f"MCP/WebUI parity: {name}, {tool}")
    print(json.dumps({"mcpParity": "3 captures, same run, rules, DPI and alerts"}), flush=True)


def showcase_report(base, captures, rows, data, dpi, strict):
    stories = json.loads((REPO / "cmd/capture/webui/showcase_stories.json").read_text())
    smb_exploitation = ["DoublePulsar Backdoor Response", "MS17-010 Probe Response"]
    floors = {
        "WannaCry-ransomware-using-EnternalBlue-exploit.pcap": smb_exploitation + ["Legacy Windows OS Detected"],
        "snort.log.1426118407.pcap": ["Webshell Command Parameter", "Reverse Shell Indicator In HTTP Request"],
        "traffic-from-malspam-pushing-Dreambot.pcap": ["Onion Destination In DNS", "Onion Destination In Cleartext HTTP"],
        "Blank-Slate-campaign-pushes-Sage-2.2-ransomware.pcap": ["udp.fanout", "Repeated Opaque HTTP Check-In"],
        "botnet-capture-20110810-neris.pcap": ["smtp.fanout", "Host Identity In HTTP Check-in", "Scripted HTTP Ad Interaction", "HTTP Check-In On IRC Port", "HTTP Request From TCP Responder", "Cleartext Logins For Many Accounts"],
        "EITest-Rig-EK-traffic.pcap": ["Exploit Kit Plugin Content", "Tor-Like Relay Certificate", "Repeated DNS Name Lookup Failure", "http.flash-referral"],
        "Hancitor-malspam-1st-run.pcap": ["Public IP Lookup Service", "Credential Stealer Gate POST", "Repeated PHP Form Check-In", "Encoded Email In Document Link", "Host-Profile Form Check-In", "Binary Fetch After Form Check-In"],
        "hancitor-malspam-traffic.pcap": ["Public IP Lookup Service", "Credential Stealer Gate POST", "Repeated PHP Form Check-In", "Encoded Email In Document Link", "Host-Profile Form Check-In", "Binary Fetch After Form Check-In"],
        "KaiXin-EK-2nd-run.pcap": ["Executable Downloaded From Internet", "Host Identity In HTTP Check-in"],
        "mail.pcap": ["Cleartext Password Captured"],
    }
    for name in ("Brazil-malspam-pushes-Banload", "Brazil-malspam-traffic-example",
                 "Brazil-malspam-Solicitacao-de-Orcamento-traffic-example",
                 "Portuguese-invoice-malspam-traffic", "whatsapp-malspam-traffic"):
        floors[name + ".pcap"] = ["Indy Library HTTP Client"]
    floors["Brazil-malspam-traffic-example.pcap"].append("Repeated Failed TCP Contact On RAT-Associated Port")
    ceilings = {
        "mail.pcap": {"Cleartext Password Captured": 20, "MMS Protocol Detected": 0, "RTMP Traffic Detected": 0},
        "snort.log.1426118407.pcap": {"policy.non-tls-on-443": 0},
        "traffic-from-malspam-pushing-Dreambot.pcap": {
            "Tor Network Traffic Detected": 2, "Tor-Like Relay Certificate": 2,
            "TLS on Unusual Port": 0, "TLS On Non-Standard Port To Public IP": 0, "SHOUTcast Server Detected": 0, "SIPS Detected": 0, "ICS Dynamic RPC Detected": 0,
        },
        "botnet-capture-20110810-neris.pcap": {"SMB External Connection": 0, "smtp.fanout": 3, "network.scan": 8, "Cleartext Password Captured": 5, "HTTP Request From TCP Responder": 1, "DNS Beaconing Pattern": 4},
        "arp-dns-eth-icmp-ip-udp-goodhttp-gooddns.pcapng": {
            "Web Scanner Activity": 12, "Excessive HTTP Errors Client": 8, "HTTP 404 Scanning": 8,
            "Directory Traversal": 1, "Directory Traversal Attack Pattern": 2,
        },
        "ultimate-PCAP-v20250325.pcapng": {"Telnet Detected": 0, "DNS Zone Transfer Attempt": 2, "Legacy Windows OS Detected": 0},
    }
    failed = False
    sources = set()
    for capture in captures:
        name = capture["name"]
        row = rows.get(name, {})
        if not row.get("isCompleted"):
            continue
        query = urllib.parse.urlencode({"sessionId": row["sessionId"]})
        def endpoint(path):
            return get(f"{base}{path}?{query}")
        errors = []
        try:
            counts = endpoint("/api/alerts/stats")
            alerts = counts.get("byRule") or {}
            audit = endpoint("/api/audit-stats")
            config = endpoint("/api/config")
            story = endpoint("/api/showcase-story")
            pack = config.get("detectionRulePack", {})
            sources.add(pack.get("sha256"))
            if strict and (config.get("admittedSettings", {}).get("dpi") is not dpi or pack.get("source") != "embedded" or not pack.get("sha256")):
                errors.append("missing or mismatched DPI/rule-pack provenance")
            if strict and not story:
                errors.append("missing capture story")
            for rule in floors.get(name, []):
                if strict and alerts.get(rule, 0) == 0:
                    errors.append(f"missing {rule}")
            if strict and any(alerts.get(rule, 0) for rule in ("Potential C2 Beaconing", "SOCKS Proxy Detection", "SOCKS Proxy Detected", "Outbound SMTP Fan-Out")):
                errors.append("retired/duplicate rule fired")
            if strict and name == "ultimate-PCAP-v20250325.pcapng":
                if alerts.get("DNS on Unusual Port", 0):
                    errors.append("local discovery or unrelated UDP triggered unusual DNS")
                if alerts.get("Tor-Like Relay Certificate", 0):
                    errors.append("unrelated TLS traffic triggered the Tor heuristic")
            if strict and alerts.get("Non-TLS Traffic on Port 443", 0):
                errors.append("unexpected non-TLS finding on 443")
            if strict:
                for rule, ceiling in ceilings.get(name, {}).items():
                    if alerts.get(rule, 0) > ceiling:
                        errors.append(f"{rule} exceeded its budget of {ceiling}")
                if name == "mail.pcap":
                    inventory = get(f"{base}/api/alerts/stats?{query}&kind=inventory").get("byRule", {})
                    for rule in ("POP3 Detected", "policy.cleartext-service"):
                        if inventory.get(rule, 0) > 30:
                            errors.append(f"{rule} repeated across the same mail endpoints")
            if strict and name == "smb.pcap" and any(alerts.get(rule) for rule in smb_exploitation):
                errors.append("ordinary SMB triggered a backdoor/probe finding")
            pages = {}
            if name.startswith("arp-dns"):
                files = endpoint("/api/extracted-files")
                pages["files"] = files.get("totalCount", 0)
                if not pages["files"] or not row.get("coverage"):
                    errors.append("missing extracted files or partial packet coverage")
            if name.startswith("botnet-capture-20110810"):
                page = endpoint("/api/fingerprints")
                pages["fingerprints"] = page.get("totalCount", 0)
                if not pages["fingerprints"]:
                    errors.append("missing fingerprint inventory")
                next_page = get(f"{base}/api/fingerprints?{query}&offset=1&limit=1&sortField=count")
                if pages["fingerprints"] > 1 and len(next_page.get("fingerprints", [])) != 1:
                    errors.append("fingerprint pagination failed")
                with urllib.request.urlopen(f"{base}/api/fingerprints/type-distribution?{query}", timeout=10) as response:
                    if b"Fingerprint Type Distribution" not in response.read(1 << 20):
                        errors.append("fingerprint chart did not render")
            out = data / "results" / row["sessionId"]
            sizes = [p.stat().st_size for p in out.rglob("*") if p.is_file()]
            if strict and name.startswith("Blank-Slate") and (len(sizes) > 30_000 or sum(sizes) > 300 << 20):
                errors.append("Sage output exceeded the file or byte budget")
            if strict and name.startswith("Blank-Slate") and not endpoint("/api/status").get("udpOmittedStreams"):
                errors.append("missing UDP retention qualification")
            print(json.dumps({"capture": name, "alertCounts": alerts, "auditCount": audit.get("totalRecords"),
                              "rulePack": pack, "outputBytes": sum(sizes), "outputFiles": len(sizes),
                              "findings": [x["rule"] for x in (story or {}).get("findings") or []],
                              "pages": pages, "failures": errors}), flush=True)
        except (OSError, ValueError) as err:
            errors.append(str(err))
            print(json.dumps({"capture": name, "failures": errors}), flush=True)
        failed |= strict and bool(errors)
    if strict and (len(sources) != 1 or set(stories) != {c["sha256"] for c in captures}):
        print("Expected a single rule-pack digest and exactly one story per input hash", file=sys.stderr)
        failed = True
    return failed


def cli_alert_parity(binary, captures, sessions, data, root, env, dpi, timeout):
    def counts(out):
        path = out / "Alert.ncap.gz"
        if not path.exists():
            return Counter()
        result = subprocess.run([str(binary), "dump", "--read", str(path), "--json"], capture_output=True, text=True, check=True, env=env)
        rows = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        return Counter((r.get("RuleName") or r.get("Name"), r.get("Severity"), r.get("Kind") or ("inventory" if r.get("Severity") == "info" else "finding")) for r in rows)

    failed = False
    for i, capture in enumerate(captures):
        service_out = data / "results" / sessions[capture["name"]]["sessionId"]
        out = root / "cli" / str(i)
        out.mkdir(parents=True)
        command = [str(binary), "capture", "-read", str(data / "pcaps" / capture["name"]), "-out", str(out), "-http", "", "-quiet", "-y", "-rules", "embedded",
                   "-capture-evidence=true", "-capture-time-idle-expiry=false", "-dns-resolution-context=false", f"-dpi={dpi}", "-flow-exports=true", "-incremental-http=false",
                   "-max-aggregate-state-bytes=100663296", "-max-retained-reassembly-bytes=0", "-max-retained-tcp-bytes=0", "-max-retained-tcp-state-bytes=0",
                   "-network-detection=true", "-payload=false", "-retain-packets=false", "-reassemble-connections=true", "-writeincomplete=true", "-ignorefsmerr=true", "-allowmissinginit=true",
                   "-conns", "-fileStorage", "files", "-geoProviders", "dbip,geolite2", "-geoDB=false", "-file-config", str(service_out / "artifact-config.yml")]
        with (out / "cli.log").open("w") as log:
            result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=timeout)
        if result.returncode not in (0, 2, 3):
            raise RuntimeError(f"CLI parity capture failed ({result.returncode}): {out}")
        cli, service = counts(out), counts(service_out)
        differences = {str(k): [cli[k], service[k]] for k in cli.keys() | service.keys() if cli[k] != service[k]}
        for label, directory, expected in (("CLI", out, sum(cli.values())), ("service", service_out, sum(service.values()))):
            inventory = json.loads((directory / "audit-output-stages.json").read_text())
            manifest = json.loads((directory / "capture-manifest.json").read_text())
            if manifest.get("auditStagesGeneration") != inventory["generation"]:
                differences[label + " stage generation"] = [inventory["generation"], manifest.get("auditStagesGeneration")]
            stage = next((s for s in inventory["stages"] if s["type"] == "Alert"), {"records": "0", "files": []})
            if int(stage["records"]) != expected:
                differences[label + " sealed Alert count"] = [int(stage["records"]), expected]
            for sealed in stage["files"]:
                data_bytes = (directory / sealed["name"]).read_bytes()
                actual = [str(len(data_bytes)), hashlib.sha256(data_bytes).hexdigest()]
                if [sealed["size"], sealed["sha256"]] != actual:
                    differences[label + " sealed " + sealed["name"]] = [[sealed["size"], sealed["sha256"]], actual]
            if expected and not stage["files"]:
                differences[label + " unsealed Alert track"] = [0, expected]
        failed |= bool(differences)
        print(json.dumps({"cliParity": capture["name"], "cli": sum(cli.values()), "service": sum(service.values()), "differences": differences}), flush=True)
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("captures", type=Path, nargs="*", help="captures to stage; default: scripts/try-pcaps.json")
    parser.add_argument("--timeout", type=float, default=3600)
    parser.add_argument("--dpi", default="true", help="try runs a DPI build; use false for nodpi binaries")
    parser.add_argument("--config", type=Path, help="netcap config root with dbs/ (default: empty)")
    parser.add_argument("--corpus-root", type=Path, default=REPO, help="root containing the pinned pcaps/ paths")
    parser.add_argument("--compare", help="base URL of a running service to compare names and sizes, e.g. https://try.netcap.io")
    parser.add_argument("--showcase", action="store_true", help="assert findings, coverage, and budgets for the pinned showcase")
    parser.add_argument("--report", action="store_true", help="collect the showcase metrics without applying the acceptance gate")
    parser.add_argument("--browser", action="store_true", help="verify independent browser contexts against the owned local service")
    parser.add_argument("--webui", action="store_true", help="run the Try browser regression with two synthetic captures")
    parser.add_argument("--node", type=Path, help="real Node executable for --browser (temporary HOME bypasses version-manager shims)")
    parser.add_argument("--mcp", action="store_true", help="verify read-only MCP and WebUI parity on the same local runs")
    parser.add_argument("--cli-parity", action="store_true", help="compare per-rule, severity and kind counts against a CLI run with the same capture settings")
    args = parser.parse_args()

    if args.webui and (args.captures or args.compare or args.config or args.showcase or args.report or args.browser or args.mcp):
        parser.error("--webui uses its own synthetic fixtures and configuration")
    if args.webui:
        root = Path(tempfile.mkdtemp(prefix="netcap-try-webui-"))
        captures = []
        for host, suffix in (("sample-a", 11), ("sample-b", 12)):
            source = root / f"{host}-{root.name}.pcap"
            write_webui_capture(source, host, suffix, partial=(suffix == 11))
            captures.append({"name": source.name, "source": source, "bytes": source.stat().st_size})
        node = str(args.node.resolve()) if args.node else subprocess.check_output(["node", "-p", "process.execPath"], text=True).strip()
    elif args.captures:
        captures = [{"name": p.name, "source": p.resolve(), "bytes": p.stat().st_size} for p in args.captures]
    else:
        pinned = json.loads((REPO / "scripts/try-pcaps.json").read_text())["captures"]
        captures = []
        for item in pinned:
            source = args.corpus_root / item["path"]
            if not source.is_file():
                sys.exit(f"missing {source}; fetch the try captures into pcaps/")
            with source.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != item["sha256"]:
                    sys.exit(f"{source} does not match its pinned SHA-256")
            captures.append({"name": item["name"], "source": source, "bytes": item["bytes"], "sha256": item["sha256"]})
    if args.showcase and (args.captures or args.dpi != "true"):
        parser.error("--showcase requires the full pinned corpus and a DPI build")

    if args.compare:
        remote = {row["name"]: row["size"] for row in get(args.compare.rstrip("/") + "/api/files/input")}
        for capture in captures:
            if remote.get(capture["name"]) != capture["bytes"]:
                print(json.dumps({"compare": capture["name"], "local": capture["bytes"], "remote": remote.get(capture["name"])}))

    if not args.webui:
        root = Path(tempfile.mkdtemp(prefix="netcap-try-parity-"))
    data, config = root / "data", root / "config"
    stage(captures, data / "pcaps")
    if args.config:
        shutil.copytree(args.config, config)
    else:
        config.mkdir()
    env = {k: os.environ[k] for k in ("PATH", "TMPDIR", "LANG") if k in os.environ}
    env.update(HOME=str(root), XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), NC_CONFIG_ROOT=str(config))
    env.pop("NETCAP_MCP_ADMIN_TOKEN", None)
    if args.mcp:
        env["NETCAP_MCP_ADMIN_TOKEN"] = secrets.token_hex(24)
    port = free_port()
    flags = [f if f != "-dpi=true" else f"-dpi={args.dpi}" for f in TRY_ARGS]
    command = [str(args.binary.resolve()), "capture", "--service", "-http", f"127.0.0.1:{port}",
               "-service-data-dir", str(data), *flags, "-service-preload-largest-n", str(max(20, len(captures)))]
    if args.webui:
        command.extend(["-geoDB=false", "-reverse-dns=false"])
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    print(json.dumps({"run": root.name, "revision": revision, "port": port, "workdir": str(root)}), flush=True)
    log = (root / "service.log").open("w")
    service = subprocess.Popen(command, env=env, cwd=root, stdout=log, stderr=log, start_new_session=True)
    base = f"http://127.0.0.1:{port}"
    names = {c["name"] for c in captures}
    deadline = time.monotonic() + args.timeout
    rows = {}
    failed = False
    try:
        while time.monotonic() < deadline and service.poll() is None:
            try:
                rows = {row["name"]: row for row in get(base + "/api/files/input") if row["name"] in names}
            except OSError:
                pass
            if len(rows) == len(names) and all(r.get("isCompleted") or r.get("error") for r in rows.values()):
                break
            time.sleep(2)
        failed = any(not rows.get(name, {}).get("isCompleted") for name in names)
        if args.showcase or args.report:
            failed |= showcase_report(base, captures, rows, data, args.dpi == "true", args.showcase)
        if args.mcp and not failed:
            check_mcp_parity(base, env["NETCAP_MCP_ADMIN_TOKEN"], rows)
        if args.webui and not failed:
            assert service.poll() is None
            browser_env = {k: env[k] for k in ("PATH", "HOME", "TMPDIR") if k in env}
            browser_env.update({k: os.environ[k] for k in ("CHROME_PATH", "NETCAP_TRY_SCREENSHOTS") if os.environ.get(k)})
            # Seed the same diagnostic sidecar as a capture hitting the UDP retention cap.
            partial = next(row for row in rows.values() if row["name"].startswith("sample-a-"))
            (data / "results" / partial["sessionId"] / "udp-stream-evidence.json").write_text('{"omittedFlows": 2}')
            result = subprocess.run([node, "scripts/qualify-try-webui.mjs", base, str(root), json.dumps(rows)],
                                    cwd=REPO / "cmd/capture/webui/frontend", env=browser_env, timeout=180)
            failed |= result.returncode != 0
        if args.browser and not failed:
            browser_env = {k: env[k] for k in ("PATH", "HOME", "TMPDIR") if k in env}
            subset = {name: {"name": name, "sessionId": rows[name]["sessionId"]}
                      for name in ("mail.pcap", "smb.pcap", "arp-dns-eth-icmp-ip-udp-goodhttp-gooddns.pcapng", "botnet-capture-20110810-neris.pcap")
                      if name in rows}
            subprocess.run([str(args.node.resolve()) if args.node else "node", "scripts/showcase-browser.mjs", base, json.dumps(get(base + "/api/version")), json.dumps(subset)],
                           cwd=REPO / "cmd/capture/webui/frontend", env=browser_env, check=True, timeout=120)
    finally:
        with log:
            stop_service(service)

    if args.cli_parity and not failed:
        failed |= cli_alert_parity(args.binary.resolve(), captures, rows, data, root, env, args.dpi, args.timeout)
    for name in sorted(names, key=lambda n: next(c["bytes"] for c in captures if c["name"] == n)):
        row = rows.get(name, {})
        out = data / "results" / row.get("sessionId", "-")
        runtime = {}
        try:
            runtime = json.loads((out / "analysis-runtime.json").read_text()).get("runtime", {})
        except (OSError, ValueError):
            pass
        status = "completed" if row.get("isCompleted") else "error" if row.get("error") else "unfinished"
        failed |= status != "completed"
        print(json.dumps({"capture": name, "status": status, "seconds": row.get("processingTime"),
                          "coverage": row.get("coverage") or None, "error": row.get("error") or None,
                          "captureEvidence": runtime.get("CaptureEvidence"),
                          "manifest": (out / "capture-manifest.json").exists()}), flush=True)
    print(json.dumps({"workdir": str(root), "log": str(root / "service.log")}))
    if args.webui:
        shutil.rmtree(data)
        for capture in captures:
            capture["source"].unlink()
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
