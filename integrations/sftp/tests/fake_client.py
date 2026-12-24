#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Substitute both external programs during offline CLI tests."""
import json
import os
import shutil
import sys
from pathlib import Path

root = Path(os.environ["FIXTURES"])
remote = root / "sftp-root"
args = sys.argv[1:]
tool = Path(sys.argv[0]).name


def record(entry):
    with (root / "calls").open("a") as out:
        out.write(entry + "\n")


def fail():
    print("fake-credential-DO-NOT-LOG")
    print("fake-credential-DO-NOT-LOG", file=sys.stderr)
    sys.exit(1)


assert "fake-credential-DO-NOT-LOG" not in str(args)
if tool == "skopeo":
    refs = json.loads((root / "tags").read_text())
    option = "--src-" if args[0] == "copy" else "--"
    assert option + "tls-verify=true" in args
    assert args[args.index(option + "authfile") + 1] == str(root / "auth.json")
    base = "docker://registry.example.org:8443/demo/base/app"
    record(args[0])
    if args[0] == "list-tags":
        assert args[-1] == base
        if (root / "retry").exists():
            (root / "retry").unlink()
            fail()
        print(json.dumps({"Tags": list(refs)}))
    elif args[0] == "inspect":
        assert "--raw" in args and args[-1].startswith(base + ":")
        tag = args[-1].split(":")[-1]
        sys.stdout.buffer.write((root / refs[tag]).read_bytes())
    else:
        assert args[0] == "copy" and "--all" in args and "--preserve-digests" in args
        assert args[-2].startswith(base + "@sha256:")
        assert args[-1] == "oci-archive:payload.tar:export"
        digest = args[-2].split("@")[1]
        shutil.copyfile(root / (digest + ".tar"), "payload.tar")
elif tool == "sftp":
    assert args[-1] == "writer@backup.example.org"
    assert args[args.index("-i") + 1] == str(root / "identity")
    assert args[args.index("-P") + 1] == "2222"
    assert args[args.index("-b") + 1] == "-"
    assert args[args.index("-F") + 1] == "/dev/null"
    assert "-oStrictHostKeyChecking=yes" in args
    assert "-oGlobalKnownHostsFile=/dev/null" in args
    assert "-oUserKnownHostsFile=" + str(root / "known_hosts") in args
    assert "-oIdentityAgent=none" in args and "-oIdentitiesOnly=yes" in args
    assert "-oBatchMode=yes" in args and "-oPreferredAuthentications=publickey" in args
    commands = sys.stdin.read().splitlines()
    assert commands[0] == "@cd /vault/demo"
    for line in commands[1:]:
        assert line.startswith("@")
        cmd, *params = line[1:].split()
        assert all(name == Path(name).name for name in params)
        record(cmd)
        if cmd == "ls":
            assert params == ["-1"]
            for item in remote.iterdir():
                print(item.name)
        elif cmd == "put":
            assert params[1].startswith(".incoming-")
            shutil.copyfile(params[0], remote / params[1])
            if (root / "corrupt").exists():
                (remote / params[1]).write_bytes(b"corrupt")
        elif cmd == "get":
            shutil.copyfile(remote / params[0], params[1])
        elif cmd == "rename":
            assert params[0].startswith(".incoming-")
            if params[1] == "snapshot.json" and (root / "block-publish").exists():
                fail()
            (remote / params[0]).replace(remote / params[1])
        elif cmd == "-rm":
            assert params[0].startswith(".incoming-")
            (remote / params[0]).unlink(missing_ok=True)
        else:
            fail()
else:
    fail()
