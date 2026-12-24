"""Loopback-only HAProxy fixture and per-request routing observations."""
import csv
import socket
from threading import Lock
import time
from urllib.parse import urlsplit

NODES = ("a", "b")
HEADER = "X-Trial-Backend"


def configuration(front, a, b):
    if len({front, a, b}) != 3 or not all(type(p) is int and 1024 <= p <= 65535 for p in (front, a, b)):
        raise ValueError("Need three distinct local ports")
    # Never retry a possibly committed write. The read-only stats socket
    # observes the same running process across failure and replacement.
    return f"""global
    nbthread 1
    stats socket unix@health.sock mode 600 level user
defaults
    mode http
    timeout connect 2s
    timeout client 25s
    timeout server 20s
    timeout check 2s
    retries 1
    retry-on conn-failure
    option redispatch 1
frontend registry
    bind 127.0.0.1:{front} ssl crt local.pem ssl-min-ver TLSv1.2
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-For %[src]
    default_backend guests
backend guests
    balance roundrobin
    option http-server-close
    option httpchk GET /api/v2.0/ping
    http-check expect status 200
    http-response set-header {HEADER} %[srv_name]
    default-server inter 500ms fall 2 rise 2
    server a 127.0.0.1:{a} check
    server b 127.0.0.1:{b} check
"""


def status(text):
    if not text.startswith("# pxname,"):
        raise ValueError("Unexpected HAProxy statistics header")
    result = {}
    for row in csv.DictReader(text[2:].splitlines()):
        if row["pxname"] == "guests" and row["svname"] in NODES:
            name = row["svname"]
            if name in result:
                raise ValueError("Duplicate backend")
            state = row["status"]
            if state == "UP" and (row["check_status"] != "L7OK" or row["check_code"] != "200"):
                state = "pending"
            result[name] = state
    if result.keys() != set(NODES):
        raise ValueError("Missing backend")
    return result


def observe(work):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(2)
        channel.connect(str(work / "health.sock"))
        channel.sendall(b"show stat\n")
        with channel.makefile("r", encoding="ascii") as stream:
            return status(stream.read())


def wait(work, process, desired_a, probe=None):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Load balancer exited")
        states = observe(work)
        if states == {"a": desired_a, "b": "UP"}:
            return "/".join(states[n] for n in NODES)
        if probe is not None:
            probe()
        time.sleep(0.1)
    raise RuntimeError("Health checks did not converge")


def route(response):
    backend = response.headers.get(HEADER)
    if backend not in NODES:
        raise RuntimeError("Missing server attribution")
    return backend


class Traffic:
    """Count only successful, measured manifest operations by backend."""

    def __init__(self):
        self.lock = Lock()
        self.counts = {name: {"push": 0, "pull": 0} for name in NODES}

    def record(self, response, **kwargs):
        if "/manifests/" not in urlsplit(response.request.url).path:
            return
        action = {("GET", 200): "pull", ("PUT", 201): "push"}.get(
            (response.request.method, response.status_code))
        if action is not None:
            with self.lock:
                self.counts[route(response)][action] += 1

    def verify(self, metrics):
        for action in ("pull", "push"):
            counts = [self.counts[name][action] for name in NODES]
            if not all(counts) or sum(counts) != metrics[action]["completed"]:
                raise RuntimeError("Unbalanced or incomplete manifest sample")
        return self.counts
