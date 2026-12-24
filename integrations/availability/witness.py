"""Read challenge-bound evidence from an independently pinned HTTPS witness."""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import http.client
import json
import re
import secrets
import ssl
import time

from route import dns_name
from switchover import Refused, require

LIMIT = 16 * 1024
TIMEOUT = 8
HEX = re.compile(r"[0-9a-f]{64}")


def distinct(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "Duplicate witness JSON field")
    return fields


def parse(response, nonce):
    # Reject ambiguous framing before reading any evidence. A short read with
    # an explicit size can return a valid JSON prefix of a truncated message.
    length = response.getheader("Content-Length")
    transfer = response.getheader("Transfer-Encoding")
    require(transfer is None or (transfer.lower() == "chunked" and length is None),
            "Unexpected witness transfer encoding")
    if length is not None:
        require(re.fullmatch(r"[0-9]{1,5}", length) and int(length) <= LIMIT,
                "Invalid witness response length")
    if response.status == 204:
        require(transfer is None and length in (None, "0"), "Unexpected witness response body")
        return None
    require(length is not None or transfer is not None, "Missing witness response framing")
    require(response.status == 200 and response.getheader("Content-Encoding", "identity").lower() == "identity"
            and re.fullmatch(r'application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?',
                             response.getheader("Content-Type", "").lower()),
            "Expected an uncompressed JSON witness response")
    body = response.read(LIMIT + 1)
    require(len(body) <= LIMIT and (length is None or len(body) == int(length)),
            "Incomplete or oversized witness response")
    fields = json.loads(body.decode("utf-8"), object_pairs_hook=distinct)
    # The standard decoder accepts non-finite floats and lone surrogates.
    json.dumps(fields, allow_nan=False, ensure_ascii=False).encode("utf-8")
    require(isinstance(fields, dict) and fields.pop("nonce", None) == nonce, "Witness challenge mismatch")
    return fields


@dataclass(frozen=True, slots=True)
class Endpoint:
    host: str
    pin: str
    port: int = 443

    def __post_init__(self):
        require(dns_name(self.host) and isinstance(self.pin, str) and HEX.fullmatch(self.pin)
                and type(self.port) is int and 1 <= self.port <= 65535,
                "Expected a witness hostname, SHA-256 certificate pin and TCP port")

    def describe(self):
        return {"host": self.host, "pin": self.pin, "port": self.port}

    def fetch(self, kind, plan):
        """Return evidence without its nonce. A 204 response means no evidence."""
        require(kind in ("fence", "replica") and isinstance(plan, str) and HEX.fullmatch(plan),
                "Invalid witness role or plan digest")
        nonce = secrets.token_hex(32)
        started = time.monotonic()
        try:
            # Connect directly. No Harbor credentials, proxies or redirects.
            connection = http.client.HTTPSConnection(
                self.host, self.port, timeout=TIMEOUT, context=ssl.create_default_context())
            with closing(connection):
                connection.connect()
                peer = connection.sock.getpeercert(binary_form=True)
                require(hashlib.sha256(peer).hexdigest() == self.pin, "Unexpected witness certificate")
                headers = {"Accept": "application/json", "Cache-Control": "no-store, no-cache",
                           "Connection": "close"}
                connection.request("GET", f"/v1/harbor/{kind}/{plan}?nonce={nonce}", headers=headers)
                with connection.getresponse() as response:
                    result = parse(response, nonce)
                require(time.monotonic() - started <= TIMEOUT, "Witness response took too long")
                return result
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            # Never expose the response body, credentials or transport diagnostics.
            raise Refused("Witness request failed or returned malformed evidence") from None
