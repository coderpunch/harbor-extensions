"""Single-host TCP dispatcher placed behind the test fixture's TLS endpoint."""
from collections import Counter, deque
from contextlib import contextmanager
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import threading


LOOPBACK = "127.0.0.1"


class Pool:
    def __init__(self):
        self.lock = threading.Lock()
        self.targets = deque()
        self.connections = Counter()
        self.refusals = Counter()

    def route(self, *ports):
        if not ports or len(set(ports)) != len(ports) or not all(0 < p < 65536 for p in ports):
            raise ValueError("Expected distinct local ports")
        with self.lock:
            self.targets = deque(ports)
            self.connections.clear()
            self.refusals.clear()

    def connect(self):
        with self.lock:
            candidates = tuple(self.targets)
            self.targets.rotate(-1)
        for port in candidates:
            try:
                upstream = socket.create_connection((LOOPBACK, port), timeout=15)
            except ConnectionRefusedError:
                # No bytes sent. Drop this backend and try the next one.
                with self.lock:
                    self.refusals[port] += 1
                    if port in self.targets:
                        self.targets.remove(port)
                continue
            with self.lock:
                self.connections[port] += 1
            return upstream
        raise ConnectionRefusedError("No available Core process")

    def counts(self):
        with self.lock:
            return dict(self.connections), dict(self.refusals)


def tunnel(client, upstream):
    # Once connected, a write may have committed. Never replay it, even on EOF.
    client.settimeout(20)
    while True:
        ready, _, _ = select.select((client, upstream), (), (), 20)
        if not ready:
            raise TimeoutError("Idle tunnel")
        for source in ready:
            payload = source.recv(65536)
            if not payload:
                return
            target = upstream if source is client else client
            target.sendall(payload)


class Dispatcher(ThreadingTCPServer):
    request_queue_size = 32
    daemon_threads = True


@contextmanager
def dispatch(pool):
    class Handler(BaseRequestHandler):
        def handle(self):
            try:
                with pool.connect() as upstream:
                    tunnel(self.request, upstream)
            except OSError:
                # Close the client connection. The TLS proxy and workload fail
                # the operation without recording the request or response.
                return

    with Dispatcher((LOOPBACK, 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()
