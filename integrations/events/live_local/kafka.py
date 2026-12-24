"""Test the standalone bridge against a disposable Apache Kafka KRaft broker."""

import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


ARCHIVE = "kafka_2.13-4.3.2"
SHA512 = (
    "c2063485f90312bba795052df3e49b8eea337adf97f1111b946c60771c7a2f08"
    "8055d2ccc7221d72fe30bd6a3f7a58348f14e14240eaddfe60446ea1c033618b"
)
ROOT = Path(__file__).resolve().parents[1]
TOPIC = "harbor.events"


def local_addresses():
    with contextlib.ExitStack() as stack:
        addresses = []
        for _ in range(3):
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            addresses.append("127.0.0.1:%d" % listener.getsockname()[1])
        return addresses


@contextlib.contextmanager
def server(command, address, directory, env):
    log = directory / (Path(command[0]).name + ".log")
    with log.open("wb") as output:
        proc = subprocess.Popen(command, cwd=directory, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            for _ in range(400):
                if proc.poll() is not None:
                    raise RuntimeError(f"{log.stem} stopped during startup")
                try:
                    host, port = address.split(":")
                    with socket.create_connection((host, int(port)), timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise TimeoutError(f"{log.stem} did not listen on {address}")
            yield
        except Exception:
            print(log.read_text(errors="replace")[-2000:])
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def verify(work):
    archive = Path(os.environ["KAFKA_TGZ"]).resolve()
    with archive.open("rb") as tgz:
        if hashlib.file_digest(tgz, "sha512").hexdigest() != SHA512:
            raise ValueError(f"Expected Apache {ARCHIVE}.tgz")
    subprocess.run(["tar", "-xzf", archive, "-C", work], check=True)
    commands = work / ARCHIVE / "bin"
    java = Path(os.environ["JAVA_HOME"]).resolve()
    env = {
        "JAVA_HOME": str(java),
        "PATH": os.environ["PATH"],
        "HOME": str(work),
        "LOG_DIR": str(work / "logs"),
        "KAFKA_HEAP_OPTS": "-Xms128m -Xmx512m",
        "KAFKA_OPTS": "-XX:ActiveProcessorCount=2",
    }

    def run(*args):
        return subprocess.run(args, check=True, cwd=work, env=env, timeout=60, stdout=subprocess.PIPE).stdout

    subprocess.run(
        ["go", "build", "-mod=readonly", "-trimpath", "-o", work / "bridge", "."],
        cwd=ROOT, check=True, env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0"),
    )
    broker, controller, bridge = local_addresses()
    password = secrets.token_hex(24)
    token = secrets.token_hex(32)
    run(java / "bin/keytool", "-genkeypair", "-alias", "broker", "-keyalg", "RSA", "-keysize", "2048",
        "-validity", "2", "-dname", "CN=127.0.0.1", "-ext", "SAN=IP:127.0.0.1",
        "-keystore", "server.p12", "-storepass", password, "-storetype", "PKCS12")
    run(java / "bin/keytool", "-exportcert", "-alias", "broker", "-rfc", "-keystore", "server.p12",
        "-storepass", password, "-file", "ca.pem")
    run(java / "bin/keytool", "-importcert", "-alias", "broker", "-file", "ca.pem",
        "-keystore", "trust.p12", "-storepass", password, "-storetype", "PKCS12", "-noprompt")
    auth = f'org.apache.kafka.common.security.scram.ScramLoginModule required username="test" password="{password}";'
    trust = f"""ssl.truststore.location={work}/trust.p12
ssl.truststore.password={password}
ssl.truststore.type=PKCS12
"""
    (work / "server.properties").write_text(f"""process.roles=broker,controller
node.id=1
controller.quorum.bootstrap.servers={controller}
controller.listener.names=CONTROLLER
listeners=BROKER://{broker},CONTROLLER://{controller}
advertised.listeners=BROKER://{broker}
listener.security.protocol.map=BROKER:SASL_SSL,CONTROLLER:PLAINTEXT
inter.broker.listener.name=BROKER
sasl.mechanism.inter.broker.protocol=SCRAM-SHA-512
sasl.enabled.mechanisms=SCRAM-SHA-512
listener.name.broker.scram-sha-512.sasl.jaas.config={auth}
ssl.keystore.location={work}/server.p12
ssl.keystore.type=PKCS12
ssl.keystore.password={password}
ssl.key.password={password}
log.dirs={work}/data
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
auto.create.topics.enable=false
{trust}""")
    (work / "client.properties").write_text(f"""security.protocol=SASL_SSL
sasl.mechanism=SCRAM-SHA-512
sasl.jaas.config={auth}
{trust}""")
    configuration = {"destinations": [{
        "kind": "kafka", "name": "stream", "kafka_brokers": [broker], "kafka_topic": TOPIC,
        "kafka_username_env": "TEST_USER", "kafka_password_env": "TEST_PASS", "types": ["PUSH_ARTIFACT"],
    }]}
    (work / "config.json").write_text(json.dumps(configuration))
    storage = commands / "kafka-storage.sh"
    cluster = run(storage, "random-uuid").strip().decode()
    run(storage, "format", "--standalone", "-t", cluster, "-c", "server.properties",
        "--add-scram", f"SCRAM-SHA-512=[name=test,password={password}]")
    with server([commands / "kafka-server-start.sh", "server.properties"], broker, work, env):
        run(commands / "kafka-topics.sh", "--bootstrap-server", broker, "--command-config", "client.properties",
            "--create", "--topic", TOPIC, "--partitions", "1", "--replication-factor", "1")
        bridge_env = {
            "SSL_CERT_FILE": str(work / "ca.pem"), "HARBOR_WEBHOOK_TOKEN": token,
            "TEST_USER": "test", "TEST_PASS": password,
        }
        with server([work / "bridge", "-listen", bridge], bridge, work, bridge_env):
            expected = []
            client = http.client.HTTPConnection(bridge, timeout=10)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            for i, kind in enumerate(["PUSH_ARTIFACT", "PULL_ARTIFACT", "PUSH_ARTIFACT"]):
                body = json.dumps({
                    "type": kind, "occur_at": 1700000000 + i, "operator": "demo",
                    "event_data": {"repository": {"namespace": "library", "repo_full_name": "library/worker"},
                                   "resources": [{"digest": "sha256:" + str(i) * 64, "tag": f"v{i}"}]},
                }).encode()
                client.request("POST", "/events", body, headers)
                response = client.getresponse()
                response.read()
                if response.status != (204 if kind == "PULL_ARTIFACT" else 202):
                    raise RuntimeError(f"unexpected webhook status {response.status}")
                if kind == "PUSH_ARTIFACT":
                    expected.append(hashlib.sha256(body).hexdigest().encode() + b"\t" + body)
            records = run(
                commands / "kafka-console-consumer.sh", "--bootstrap-server", broker, "--topic", TOPIC,
                "--command-config", "client.properties", "--partition", "0", "--from-beginning",
                "--timeout-ms", "30000", "--max-messages", "2", "--formatter-property", "print.key=true",
            )
            if records.splitlines() != expected:
                raise RuntimeError("Kafka record keys or payloads differ from the original events")
            # Broker visibility and the local queue commit are independent.
            for _ in range(50):
                client.request("GET", "/status", headers=headers)
                if json.load(client.getresponse())["queued_bytes"] == 0:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("records consumed but not acknowledged")
            client.close()
            offsets = run(
                commands / "kafka-get-offsets.sh", "--bootstrap-server", broker,
                "--command-config", "client.properties", "--topic", TOPIC,
            )
            if offsets.strip() != f"{TOPIC}:0:2".encode():
                raise RuntimeError("unexpected duplicate records or unfiltered pull")
            print("PASS Kafka SASL_SSL/SCRAM-SHA-512, filtered pull, two exact push records and drained queue")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="harbor-kafka-") as tmp:
        verify(Path(tmp))
