"""One disposable, public-key-only SFTP directory for Harbor transfer jobs."""

import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import PurePosixPath
import socketserver
import threading

import paramiko as ssh


class Account(ssh.ServerInterface):
    def __init__(self, client_key):
        self.client_key = client_key

    def check_auth_publickey(self, username, key):
        if username == "archive" and key == self.client_key:
            return ssh.AUTH_SUCCESSFUL
        return ssh.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "publickey"

    def check_channel_request(self, kind, chanid):
        return ssh.OPEN_SUCCEEDED if kind == "session" else ssh.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def errors_as_status(method):
    def invoke(self, *args):
        try:
            return method(self, *args)
        except OSError as exc:
            return ssh.SFTPServer.convert_errno(exc.errno)
    return invoke


class File(ssh.SFTPHandle):
    def chattr(self, attr):
        # The fixture accepts only the private file mode requested by the exporter.
        if attr.st_mode != 0o600 or not hasattr(self, "writefile"):
            return ssh.SFTP_PERMISSION_DENIED
        os.fchmod(self.writefile.fileno(), attr.st_mode)
        return ssh.SFTP_OK


class Archive(ssh.SFTPServerInterface):
    def __init__(self, server, root):
        super().__init__(server)
        self.root = root

    def local(self, remote):
        path = PurePosixPath(remote)
        if str(path) == "/archive":
            return self.root
        if str(path.parent) != "/archive" or path.name == "..":
            raise PermissionError(13, "Outside test directory")
        return self.root / path.name

    @errors_as_status
    def stat(self, path):
        return ssh.SFTPAttributes.from_stat(self.local(path).lstat())

    lstat = stat

    @errors_as_status
    def open(self, path, flags, attr):
        file = self.local(path)
        fd = os.open(file, flags | os.O_NOFOLLOW, 0o600)
        handle = File(flags)
        if flags & os.O_WRONLY:
            handle.writefile = os.fdopen(fd, "wb")
        else:
            handle.readfile = os.fdopen(fd, "rb")
        return handle

    @errors_as_status
    def rename(self, old, new):
        self.local(old).rename(self.local(new))
        return ssh.SFTP_OK

    @errors_as_status
    def remove(self, path):
        self.local(path).unlink()
        return ssh.SFTP_OK


@contextmanager
def sftp(work):
    root = work / "archive"
    root.mkdir()
    host = ssh.RSAKey.generate(2048)
    client = ssh.RSAKey.generate(2048)
    private = work / "client.key"
    client.write_private_key_file(str(private))
    fingerprint = base64.b64encode(hashlib.sha256(host.asbytes()).digest()).decode().rstrip("=")
    done = threading.Event()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with (work / "connections").open("ab") as count:
                count.write(b".")
            with ssh.Transport(self.request) as transport:
                transport.handshake_timeout = 5
                transport.add_server_key(host)
                transport.set_subsystem_handler("sftp", ssh.SFTPServer, Archive, root)
                transport.start_server(server=Account(client))
                while transport.is_active() and not done.wait(0.1):
                    pass

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield dict(sftp_address=f"127.0.0.1:{server.server_address[1]}", sftp_user="archive",
                       sftp_key_file=str(private), sftp_host_key="SHA256:" + fingerprint, directory="/archive")
        finally:
            done.set()
            server.shutdown()
            thread.join()
