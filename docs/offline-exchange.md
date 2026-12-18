# Verifying a delivery without MCP

**18 December 2026 · Reproducible local experiment · Stage 2A**

A recipient can check an artifact without an MCP server. This example asks
whether changing the carrier changes the evidence available to the verifier.
It also shows how a queue can report success before a recipient has done any work.

## Run

From a clean checkout, using Python 3.10 or later:

```sh
python3 -I -B -S scripts/demo_offline_exchange.py
sha256sum -c SHA256SUMS
```

The first command requires only Python's standard library. The second runs
the repository's checksum check on a system with GNU coreutils.
The program prints one JSON record. Exit 0 means all eleven checks passed.
An unexpected result or execution error returns a nonzero exit status.

## What crosses the boundary

The sender reads the existing fictional
[trajectory root](../tools/examples/echo-lineage-v1/TRAJECTORY_ROOT.example.json).
The parent launches a fresh local Python process for each trial.

| Carrier | What the parent does | What the child reads |
| --- | --- | --- |
| File | Places the bytes in an empty temporary directory before launch | A single file with a fixed name |
| Pipe | Writes the bytes to the child's standard input | The bounded input stream |

The recipient reads at most 4,097 bytes to enforce a 4,096-byte limit.
It compares the raw file digest with a fixed reference from the experiment,
parses the same bytes with the project's strict JSON reader, then calls the
[Stage 2A verifier](../tools/tools/echo_lineage.py) for a trajectory root.
It returns a JSON observation on standard output. The parent compares all
four fields against expected values.

Both carriers returned this observation in the 18 December run:

```json
{
  "recipient": "fictional-reader",
  "file_sha256": "10d59cb97117f2b1c115634512d9774724781fde37cc4fa56a524e68cc543889",
  "bytes_read": 1114,
  "status": "verified_only"
}
```

The file digest covers the exact distributed bytes including whitespace.
The protocol's internal document digest uses a different scope.

## Controls

| Check | Expected observation |
| --- | --- |
| File, pipe, and equality of the two observations (3) | Each matches the reference and both agree |
| Missing local digest (1) | No verification decision |
| Changed acceptance flag over each carrier (2) | File digest mismatch |
| Changed flag with a recomputed outer digest (1) | Internal document validation fails |
| Queue-only message, wrong recipient, wrong file digest (3) | Each fails the parent's observation check |
| Input above the bound (1) | Rejected before parsing |

## Limits and design implications

The parent explicitly starts the reader. A deployment needs a separate way
to start a consumer. The process boundary here assumes a trusted local
checkout and host. An attacker controlling the child could fabricate a
matching observation. The constant recipient label provides no authentication.
A repeated run can yield an identical observation. The experiment supplies
no freshness, anti-replay, secrecy, remote identity or durable delivery guarantee.

No agent state is accepted, imported or activated. No hosted model participates.
The example neither calls a service nor exercises a live message bus.
An operational system would also need to bind the caller to a permitted
profile, record the authorization decision, and track pending work separately
from its read position. A receipt alone cannot establish consent.

## Chronology and reproduction

The [7 October snapshot](https://github.com/robertjordan1990/echo-lineage/blob/a1fc9c5a7f8e4b8a6c5113be7d5e204292cdbc6b/README.md)
already describes offline artifact transfer and separates transport from
acceptance. Its recorded Git date applies to that snapshot.
This [example](../scripts/demo_offline_exchange.py) was written and run on
18 December 2026 against [the November baseline](https://github.com/robertjordan1990/echo-lineage/commit/6e7da05fdeef8cca4f16499d6a4caef43bc81a57).
The [release manifest](../SHA256SUMS) pins the example, this note and the
fixture. Git dates and checksums alone establish neither priority nor authorship.
Attribution follows the [project notice](../NOTICE.md).
