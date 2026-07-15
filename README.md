# Packet Ingestion Pipeline

Module 1 of "The Midnight Protocol" — captures/imports raw traffic and turns
it into clean, structured data for every downstream module (DPI, signature
detection, AI anomaly detection, timeline, evidence export).

## What's in here

```
network_forensics/
├── ingestion/
│   ├── models.py          PacketRecord + FlowRecord (the normalized output types)
│   ├── packet_parser.py   raw Scapy packet -> PacketRecord
│   ├── pcap_importer.py   streaming PCAP/PCAPNG file import
│   ├── live_capture.py    live interface capture (needs root)
│   ├── flow_tracker.py    groups packets into bidirectional flows/sessions
│   ├── evidence.py        SHA-256 hashing for chain-of-custody
│   ├── sinks.py           output adapters: JSONL (works now), Kafka/Elasticsearch (stubs)
│   └── cli.py             command-line runner
├── dpi/
│   ├── models.py          DNSDecoded / HTTPDecoded / SMTPDecoded / DecodedRecord
│   ├── dns_decoder.py     DNS decode + tunneling heuristic (length/entropy/qtype)
│   ├── http_decoder.py    plaintext HTTP/1.x request & status line + header parsing
│   ├── smtp_decoder.py    SMTP command/reply parsing
│   ├── utils.py           Shannon entropy helper
│   ├── dpi_engine.py      dispatches a raw packet to the right decoder
│   └── cli.py             command-line runner (reuses ingestion's PcapImporter)
├── detection/
│   ├── models.py          Alert data model
│   ├── rules.json         bundled signature ruleset (IPs, domains, User-Agents, payload patterns)
│   ├── rule_loader.py      loads rules.json (or a custom path)
│   ├── signature_engine.py matches packets/DPI output against the ruleset
│   ├── beaconing.py        flags suspiciously regular-interval connections (C2 check-in pattern)
│   └── cli.py              command-line runner: ingestion + DPI + signatures + beaconing in one pass
├── demo/
│   ├── server.py          Flask backend: replays a PCAP through the real pipeline, streams events (SSE)
│   └── static/
│       └── dashboard.html live console UI — single file, zero external dependencies
├── generate_test_pcap.py  makes a synthetic test file (see below)
└── requirements.txt
```

## Live demo for judges (module 4)

This is the thing to actually have open on your laptop during judging. It's
a real web app — not slides — that replays `sample.pcap` (or any PCAP you
point it at) through the **actual** ingestion → DPI → signature →
beaconing pipeline you already have, and streams every packet and alert to
a live console in your browser as it happens.

```bash
cd demo
python3 server.py --pcap ../sample.pcap --port 5000
# open http://localhost:5000
```

Click **Begin Capture**. You'll see:
- a live oscilloscope-style pulse trace of packet arrivals, color-coded by
  protocol, spiking red on every alert
- case header with the source file's SHA-256 (chain-of-custody, visible
  from second one — a nice thing to point out to evaluators)
- live stat tiles (packets processed, active flows, alerts by severity)
- a real-time alert feed — known-bad-IP/domain hits, the EICAR
  payload-signature match, the suspicious User-Agent, DNS-tunneling
  flags with their reasons, and — right at the end, once there's enough
  data — the beaconing alert with a small interval sparkline
- a live packet stream panel underneath

Use the speed selector (0.5x–4x) to control how long the run takes — at
1x the bundled sample takes about 15–20 seconds end to end, which is a
good length for a live walkthrough with narration. **Reset Case** clears
everything and lets you re-run for the next judge without restarting the
server.

**Runs fully offline.** No CDN, no external fonts, no internet calls —
everything (fonts, the pulse-trace rendering, all logic) is self-contained,
specifically so venue wifi being flaky or absent can't break your demo.

**To demo with a different/bigger PCAP:** `python3 server.py --pcap
/path/to/other.pcap`. Same pipeline, no code changes.

**What this is not:** a production dashboard. It's a single-session demo
server (one replay at a time, in-memory state, Flask's dev server) built
specifically to be reliable in front of judges — not the "real-time
dashboard" must-have in production form, which would sit in front of your
actual React frontend and a message queue. Treat this as the honest,
working proof that every module underneath it is real and wired together,
not as the final architecture.

## Signature-based detection + beaconing (module 3)

```bash
python3 -m detection.cli --pcap sample.pcap --out-dir ./out
```

Runs the full must-have pipeline in one pass (import → DPI → signature
match → beaconing analysis) and writes `alerts.jsonl`. On the test PCAP
this correctly produces: known-bad-IP hits, known-bad-domain hits,
DNS-tunneling flags, a suspicious User-Agent match, a payload-signature
match (EICAR test string, used specifically because it's a public,
standardized test string — safe to ship, and proves the detector fires
end-to-end), and exactly one beaconing alert for the one genuinely
periodic connection in the test data.

**Extending the ruleset:** edit `detection/rules.json` (or point
`--rules` at your own file) — no code changes needed to add new bad
IPs/domains/User-Agents/payload strings. This mirrors how Suricata/YARA
rule updates work, which your evaluators will likely recognize.

**Beaconing heuristic, and an honest caveat from testing it:** flags a
src/dst pair when packets arrive at a near-constant interval
(coefficient of variation ≤ 0.15) with a mean interval of at least 1
second. That floor matters — during testing, sub-second packet bursts
from a single logical exchange (a TCP handshake, one DNS lookup burst,
one SMTP session) initially produced false "beaconing" alerts, because
their packets are also evenly spaced, just for an unrelated reason. Real
C2 beacons check in every several seconds to minutes, never in
sub-second bursts, so the 1-second floor is a legitimate detector
property, not a workaround for the test data. Still, this is a
statistical heuristic, not a certainty — flag it in your report as
"possible" beaconing, and treat repeated, sustained periodicity across a
longer capture as stronger evidence than a short one.

## Deep Packet Inspection (module 2)

```bash
python3 -m dpi.cli --pcap sample.pcap --out-dir ./out
```

Writes `decoded.jsonl` — one record per packet that DPI recognized (most
packets, e.g. bare TCP ACKs, produce no DPI record, which is expected).
Each record carries `app_protocol` plus one of `dns` / `http` / `smtp`.

**DNS tunneling heuristic:** flags a query when its full name, longest
label, or label entropy crosses a threshold (see `dns_decoder.py` for the
exact numbers), and separately when an unusual qtype (TXT/NULL/CNAME) pairs
with a long/high-entropy label. Each flagged query lists *why* it was
flagged (`tunneling_reasons`) — useful both for your report generator and
for justifying the flag to an evaluator. This is a per-packet heuristic;
the dedicated tunneling-detection module should still confirm with
flow-level signals (query volume/rate to one name over time).

**HTTP/SMTP decoders are single-packet.** They parse whichever packet
contains the request-line/status-line/command and its headers; a request
whose body spans multiple TCP segments won't have the body reassembled.
Full TCP stream reassembly (matching packets to a flow via `flow_tracker.py`
and concatenating payloads in sequence order) is the natural next
improvement here — flagging it explicitly rather than pretending it's
handled.

## Quick start

```bash
pip install -r requirements.txt

# Import a PCAP file
python3 -m ingestion.cli --pcap sample.pcap --out-dir ./out \
    --case-id "CCB/AHM/2026/0042" --investigator "Officer Name"

# Live capture on an interface for 30s (needs sudo/root on Linux)
sudo python3 -m ingestion.cli --interface eth0 --timeout 30 --out-dir ./out
```

This writes three files to `--out-dir`:
- `packets.jsonl` — one normalized packet record per line
- `flows.jsonl` — one bidirectional session record per line
- `evidence_manifest.json` — SHA-256 of the source file, packet count,
  capture time window, case ID — the seed of your chain-of-custody record

## Testing without real capture data

We don't have network access to pull samples from
malware-traffic-analysis.net in this environment, so `generate_test_pcap.py`
builds a synthetic PCAP with normal DNS/HTTP/TCP traffic plus a run of
oversized base32-encoded DNS TXT queries to one external IP — a stand-in for
a DNS-tunneling exfil pattern, useful for testing this pipeline and, later,
the tunneling detector:

```bash
python3 generate_test_pcap.py
python3 -m ingestion.cli --pcap sample.pcap --out-dir ./out
```

Grab a real sample later from malware-traffic-analysis.net for your actual
demo — it's a well-known source of real malicious PCAPs used at exactly this
kind of competition.

## Design choices worth knowing about

- **Streaming, not `rdpcap`.** Uses `scapy.utils.PcapReader` so multi-GB
  investigation captures don't need to fit in memory before analysis starts.
- **Never silently drops a packet.** Malformed/truncated packets are still
  emitted, flagged with `malformed: true` and a `parse_warning`. A forensic
  tool that quietly discards evidence is worse than one that flags it —
  this matters if the pipeline's completeness is ever challenged in court.
- **Hash before you parse.** The source file's SHA-256 is computed before
  any parsing happens, so the evidentiary hash reflects exactly the bytes
  that came in.
- **Port-based `app_protocol_guess` only.** This layer does NOT decode
  payloads — it's a coarse hint (port 53 → "DNS", etc.) for the next module.
  Real DPI (actually parsing DNS/HTTP/SMTP payload structure) is separate
  and should overwrite/confirm this field.
- **Flow key is direction-normalized.** A→B and B→A packets land in the
  same `FlowRecord`, with `fwd_*`/`rev_*` counters kept separate — this is
  what "Session Reconstruct" and the anomaly detector need.

## Wiring into the rest of the stack

- **Real-time dashboard / WebSocket feed:** pass a callback into
  `LiveCapture(on_packet=...)` — call your WebSocket broadcast from there
  instead of (or in addition to) writing to `JSONLSink`.
- **Kafka / Elasticsearch:** `sinks.py` has stub classes (`KafkaSink`,
  `ElasticsearchSink`) with the exact interface to fill in — nothing in
  `pcap_importer.py`, `live_capture.py`, or `flow_tracker.py` needs to
  change once you do.
- **Signature detection / AI anomaly detection:** both should consume
  `FlowRecord`s (and `PacketRecord`s for signature matching on payloads).
  `flow.byte_count`, `flow.duration`, `flow.fwd_packets/rev_packets` are the
  natural feature set for an Isolation Forest model.
- **Evidence / case management:** `evidence.build_ingestion_manifest()` is
  the object to persist into your case database and immutable audit log.

## Known limitation

Live capture requires root/`CAP_NET_RAW` on whatever machine actually runs
it — that's an OS permission, not something the code works around. It'll
raise a clear `PermissionError` with the fix instead of a raw traceback.

## Not built yet (next modules, per the project roadmap)

AI anomaly detection (Isolation Forest on flow features), dedicated
flow-level ICMP tunneling detection, forensic timeline correlation UI,
case/evidence management, and PDF report export are still separate
modules — ingestion, DPI, signature/beaconing detection, and a live demo
console are done.
