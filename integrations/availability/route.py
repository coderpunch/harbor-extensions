"""Move one CNAME on a specific primary using signed, conditional DNS updates."""
from dataclasses import dataclass
from ipaddress import ip_address
import os
from pathlib import Path
import re
import stat
import subprocess

from switchover import Refused, require
from values import hostname, read_json


def dns_name(name):
    return hostname(name) and "." in name and not name.split(".")[-1].isdigit()


def bind(command, payload=""):
    try:
        result = subprocess.run(command, input=payload, capture_output=True, text=True, timeout=15,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        raise Refused("BIND command unavailable or timed out. Check authoritative DNS") from None
    # Never forward command output. It can include key or signature data.
    require(result.returncode == 0 and not result.stderr, "BIND command failed. Check authoritative DNS")
    return result.stdout


@dataclass(frozen=True)
class Route:
    zone: str
    alias: str
    primary: str
    port: int
    ttl: int
    key_name: str
    key_file: str
    certificates: dict

    def __post_init__(self):
        require(dns_name(self.zone) and dns_name(self.alias) and self.alias.endswith("." + self.zone)
                and hostname(self.key_name), "Invalid zone, alias or TSIG key name")
        try:
            require(isinstance(self.primary, str) and "%" not in self.primary
                    and str(ip_address(self.primary)) == self.primary, "Expected a literal primary IP address")
        except ValueError:
            raise Refused("Invalid DNS primary address") from None
        require(type(self.port) is int and 1 <= self.port <= 65535
                and type(self.ttl) is int and 1 <= self.ttl <= 300, "Invalid primary port or TTL")
        require(isinstance(self.certificates, dict) and len(self.certificates) == 2
                and all(dns_name(host) and re.fullmatch("[a-f0-9]{64}", pin)
                        for host, pin in self.certificates.items())
                and len(set(self.certificates.values())) == 2, "Provide two distinct SHA-256 TLS certificate pins")
        require(Path(self.key_file).is_absolute(), "Expected an absolute TSIG file path")

    @classmethod
    def load(cls, path):
        return cls(**read_json(path))

    def describe(self):
        return {k: v for k, v in vars(self).items() if k != "key_file"}

    def check_key(self):
        meta = Path(self.key_file).lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and stat.S_IMODE(meta.st_mode) in (0o400, 0o600), "Expected an owner-only TSIG key file")

    def current(self):
        self.check_key()
        text = bind(["dig", "-r", "+tcp", "+time=4", "+tries=1", "+norecurse", "+noedns",
                     "+noall", "+comments", "+answer", "+additional", "-k", self.key_file,
                     "-p", str(self.port), "@" + self.primary, self.alias + ".", "IN", "CNAME"])
        # Keep dig's verification warnings enabled and reject any unexpected text.
        # The additional section can contain glue addresses.
        message = re.fullmatch(
            r";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: (\d+)\n"
            r";; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: \d+, ADDITIONAL: \d+\n\n"
            r";; ANSWER SECTION:\n([^;\n]+)\n\n"
            r"(?:;; ADDITIONAL SECTION:\n(?:[^;\n]+\n)+\n)?"
            r";; TSIG PSEUDOSECTION:\n([^;\n]+)\s*", text)
        require(message, "Expected one signed, authoritative, successful CNAME response")
        ident, answer, signature = message.groups()
        sig = signature.split()
        require(len(sig) == 12 and sig[:5] == [self.key_name + ".", "0", "ANY", "TSIG", "hmac-sha256."]
                and sig[7] == "32" and sig[-3:] == [ident, "NOERROR", "0"], "Unverified DNS response")
        fields = answer.split()
        require(len(fields) == 5 and fields[:4] == [self.alias + ".", str(self.ttl), "IN", "CNAME"]
                and fields[4].endswith(".") and dns_name(fields[4][:-1]), "Unexpected CNAME owner, TTL or target")
        return fields[4][:-1]

    def replace(self, old, new):
        require(dns_name(old) and dns_name(new) and old != new
                and self.alias not in (old, new), "Invalid CNAME transition")
        self.check_key()
        # One RFC 2136 update. The primary compares the old RRset at commit.
        payload = (f"server {self.primary} {self.port}\nzone {self.zone}.\n"
                   f"prereq yxrrset {self.alias}. IN CNAME {old}.\n"
                   f"update delete {self.alias}. IN CNAME\n"
                   f"update add {self.alias}. {self.ttl} IN CNAME {new}.\nsend\n")
        output = bind(["nsupdate", "-v", "-k", self.key_file], payload)
        require(not output and self.current() == new, "Route change unconfirmed. Inspect the DNS primary")
