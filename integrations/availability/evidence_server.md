# Publish controller observations to the recovery watcher

Use [evidence_server.py](evidence_server.py) when an independent controller
can write a protected local file but cannot directly serve the witness HTTPS
API. This adapter only reads observations. It cannot fence a site, establish
replication progress, generate a decision from a failed health probe or grant
a recovery approval.

The [Linux appliance controllers](region-controller.md) implement this
file protocol for one specific single-disk layout. Use separate hosts and
observation directories for their fencing and replication processes.

## Trust and installation

Run the two instances in separate failure and administrative domains. Keep
each independent of Harbor, the recovery watcher and the other witness.
The writer for the fence record must observe durable isolation of the old
writer across restart. The replica controller must independently verify
replay through the last acknowledged write. Neither publisher needs Harbor
credentials, DNS update keys or access to its peer.

1. Assign each listener its own private IPv4 address, DNS name, TLS certificate
   and private key. Use a certificate matching the name and a chain trusted
   by the recovery watcher. Obtain each leaf certificate's SHA-256 fingerprint
   from a trusted copy and pin it in the [witness configuration](witnesses.example.json).
   Set each endpoint's `port` to the actual listener port. The client defaults
   to 443 and the unprivileged server defaults to 8443. Certificate rotation
   requires a new reviewed plan.
2. On each witness host, use a dedicated non-root service account. Create
   the observation directory with mode 0700 and give the service a **read-only
   mount** of the controller's local directory, with matching UID. Protect
   all parent paths and executables against replacement. Keep the serving key
   and certificate outside this directory. The unencrypted key must be a
   private, single-link regular file owned by the service with mode 0400 or
   0600. Protect the key and the underlying volume.
3. Restrict listener access to the watcher's private network identity using
   host firewall rules and an authenticated network. The server verifies no
   client credentials. Anyone who can reach this endpoint and knows the
   plan digest can read the evidence. Do not expose these services publicly.
   Use direct TLS connections without a shared HTTP cache, TLS terminator
   or query logging.

For example, on the fence witness, use absolute paths and a dedicated private
address. The default bind address is loopback.

```bash
python3 -I -B /opt/harbor/evidence_server.py --kind fence \
  --directory /run/harbor-witness/observations \
  --cert /etc/harbor-witness/chain.pem --key /etc/harbor-witness/key.pem \
  --bind 10.40.1.8 --port 8443
```

Run the second instance on its own host with `--kind replica`, a different
address and its own certificate and key. To calculate a pin on each host,
run the following in Bash with the trusted certificate chain, leaf first.

```bash
set -eo pipefail
openssl x509 -in /etc/harbor-witness/chain.pem -outform DER | sha256sum
```

## Controller contract

Use the exact fields required by the [controller protocol](region-loss.md#what-the-controllers-must-serve).
Publish a UTF-8 JSON object to a new temporary regular file in the protected
directory. Use mode 0600 or 0400 and the listener UID. Close the file and
atomically rename it to `<plan>.json`. The filename stem and the `plan`
field are the reviewed approval digest in lowercase hex. Keep the record
within 16 KiB including the nonce that the adapter adds. Store no secrets
in these records. The TLS response includes every property.

- The controller supplies its actual `kind` and `observed` time in integer
  Unix seconds. Keep clocks synchronized. Publish a new observation only
  after independently verifying the claimed state again. Do not advance
  timestamps by copying or touching an old decision.
- When the condition ceases to hold, atomically withdraw the observation by
  unlinking the record. Removing the file prevents further positive reads.
  It cannot revoke an action already authorized or reverse a DNS change.
  The externally enforced source fence must remain effective throughout
  recovery and subsequent operation.
- Reject duplicate keys, non-finite numbers and any property named `nonce`
  at the producer. The adapter rejects them as well. It never refreshes a
  timestamp. The watcher validates the complete evidence from both sides
  and checks the plan, incident, state and watermark.

The only accepted operation is a bodyless HTTP/1.1
`GET /v1/harbor/<kind>/<plan>?nonce=<challenge>` over TLS. Both hex
strings have 64 lowercase digits. The endpoint serves one configured role.
Every reply has `Cache-Control: no-store`. An absent record returns 204.
An unsafe, malformed, oversized, mismatched, future or more than 30 seconds
old record returns 503. A valid result returns 200 with the current
challenge in `nonce` and the original controller observation unchanged.
Each listener allows eight concurrent workers and sets a five-second socket
timeout. Monitor availability and evidence freshness from the private
control plane. A timeout must never be treated as evidence of isolation.

## Local verification

Run `python3 -B test_evidence_server.py -v` from this directory using Python
3.11 or later and the OpenSSL command-line tools. The test creates temporary
TLS certificates for two distinct roles and runs both listeners on loopback.
It checks the actual pinned client, atomic replacement, stale and invalid
records, link substitution, permissions and refusal of unsupported requests.
It does not operate an infrastructure fencing or replication service.
