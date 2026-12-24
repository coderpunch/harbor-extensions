#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Plan or apply a digest-pinned copy between existing Harbor projects."""

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from registry import (COMPONENT, DIGEST, IMAGES, INDEXES, MAX_BLOB, TAG, Harbor,
                      Refused, document, require, sha)


def project_name(value):
    return isinstance(value, str) and len(value) <= 255 and re.fullmatch(COMPONENT, value)


def order(graph, root):
    """Validate the Core limits, counting shared branches once per incoming path."""
    require(graph.keys() == {"projects"} and isinstance(graph["projects"], dict), "Expected projects map")
    children = graph["projects"]
    for parent, targets in children.items():
        require(project_name(parent) and isinstance(targets, list) and 1 <= len(targets) <= 16
                and all(map(project_name, targets)) and len(targets) == len(set(targets)),
                "Invalid project links")

    def expand(name, ancestors, result):
        require(len(ancestors) <= 4 and name not in ancestors and len(result) < 33,
                "Cyclic or oversized linked graph")
        result.append(name)
        for child in children.get(name, []):
            expand(child, [*ancestors, name], result)

    for parent in children:
        expand(parent, [], [])
    result = []
    expand(root, [], result)
    return list(dict.fromkeys(result))


def settings(args):
    require(project_name(args.project), "Expected a valid source project")
    if args.mode == "local":
        require(args.links is None, "Local mode takes no link graph")
        graph = {"projects": {}}
    else:
        require(args.links, "Provide the active links file")
        with args.links.open("rb") as f:
            raw = f.read((1 << 20) + 1)
        require(len(raw) <= 1 << 20, "Graph exceeds 1 MiB")
        graph = document(raw)
        require(args.project in graph["projects"], "Root must have links")
    names = order(graph, args.project)
    if args.mode == "linked":
        require(not args.destination, "Use --map in linked mode")
        mapping = dict(item.split("=", 1) for item in args.map)
        require(len(mapping) == len(args.map) and set(mapping) == set(names)
                and len(set(mapping.values())) == len(names) and all(map(project_name, mapping.values())),
                "Map each reachable source exactly once to a distinct destination")
    else:
        require(not args.map and project_name(args.destination), "Expected a single --destination")
        mapping = dict.fromkeys(names, args.destination)
    if args.source == args.target:
        require(set(mapping.values()).isdisjoint(names), "Overlapping source and destination projects")
    require(not args.all_repositories or args.all_tags, "Use --all-repositories with --all-tags")
    require(len(set(args.repository)) == len(args.repository) and len(set(args.tag)) == len(args.tag)
            and len(names) * max(len(args.repository), 1) * max(len(args.tag), 1) <= 1024, "Duplicate or excessive selection")
    for repo in args.repository:
        validate_path(repo, mapping)
    require(all(TAG.fullmatch(tag) for tag in args.tag), "Invalid tag")
    return {"mode": args.mode, "root": args.project, "order": names, "mapping": mapping,
            "links": {name: graph["projects"].get(name, []) for name in names},
            "repositories": sorted(args.repository), "tags": sorted(args.tag)}


def validate_path(repo, mapping):
    require(len(repo) <= 255 and re.fullmatch(rf"{COMPONENT}(?:/{COMPONENT})*", repo)
            and all(len(name + "/" + repo) <= 255 for name in [*mapping, *mapping.values()]),
            "Invalid repository path")


def inventory(selection, source):
    names, mapping = selection["order"], selection["mapping"]
    repos = set(selection["repositories"])
    if not repos:
        for name in names:
            repos.update(source.repositories(name))
            require(len(repos) * len(names) <= 1024, "Too many repositories, select a subset")
    count = 0
    for repo in sorted(repos):
        validate_path(repo, mapping)
        tags = set(selection["tags"])
        if not tags:
            for name in names:
                tags.update(source.tags(name + "/" + repo))
                require(len(tags) <= 1024, "Too many tags, select a subset")
        count += len(names) * len(tags)
        require(count <= 1024, "Too many source tag lookups, select a subset")
        if tags:
            yield repo, sorted(tags)
        else:
            require(not selection["repositories"], "No tags in selected repository")
    require(count, "No tagged content was found")


def root_grant(source, plan, repo):
    names = plan["order"]
    ids = [plan["sources"][n]["id"] for n in names]
    return source.grant(plan["root"] + "/" + repo, links=ids if len(names) > 1 else None)


def check_tag(site, repo, tag, digest, grant):
    require(site.manifest(repo, tag, grant)[0] == digest, "Registry and Harbor tag resolution disagree")


def make_plan(selection, source, target):
    plan = dict(selection, schema=1, source=source.identity, target=target.identity,
                copies=[], shadowed=[], sources={}, destinations={})
    for name in selection["order"]:
        project = source.project(name)
        require(not project["proxy"] or (selection["mode"] == "flattened" and name != plan["root"]),
                "Proxy cache is only supported as a linked read in flattened mode")
        plan["sources"][name] = project
    for name in sorted(set(selection["mapping"].values())):
        project = target.project(name)
        require(project["public"] == "false" and not project["proxy"], "Target must be a private non-proxy project")
        plan["destinations"][name] = project
    for repo, tags in inventory(selection, source):
        root = selection["root"] + "/" + repo
        grant = root_grant(source, plan, repo)
        for tag in tags:
            found = False
            for name in selection["order"]:
                own = name + "/" + repo
                digest = source.resolve(own, tag)
                if digest is None:
                    continue
                if found and selection["mode"] == "flattened":
                    plan["shadowed"].append({"source": name, "repository": repo, "tag": tag, "digest": digest})
                    continue
                if selection["mode"] == "flattened":
                    check_tag(source, root, tag, digest, grant)
                else:
                    check_tag(source, own, tag, digest, grant if own == root else source.grant(own))
                dest = selection["mapping"][name]
                path = dest + "/" + repo
                present = target.resolve(path, tag)
                require(present in (None, digest), f"Conflicting destination tag {path}:{tag}")
                target.grant(path, write=True)
                found = True
                plan["copies"].append({"source": name, "target": dest, "repository": repo, "tag": tag,
                                       "digest": digest, "action": "verify" if present else "copy"})
            require(found, f"No readable source for {repo}:{tag}")
    return plan


def descriptor(value):
    require(isinstance(value, dict) and isinstance(value["mediaType"], str) and value["mediaType"]
            and DIGEST.fullmatch(value["digest"]) and type(value["size"]) is int
            and 0 <= value["size"] <= MAX_BLOB and "urls" not in value and "data" not in value,
            "External, embedded, oversized or invalid descriptor")
    return value["digest"], value["size"]


def transfer(source, target, src, dst, digest, read, write, copy):
    """Postorder copy, including every platform. Read back each digest from the destination."""
    seen = set()
    count = 0

    def visit(ref, depth, expected_size=None, expected_type=None):
        nonlocal count
        require(depth <= 8, "Manifest graph too deep")
        actual, content, raw = source.manifest(src, ref, read)
        require(ref == actual == sha(raw) and (expected_size is None or len(raw) == expected_size)
                and (expected_type is None or content == expected_type), "Source manifest descriptor mismatch")
        manifest = document(raw)
        require(manifest["schemaVersion"] == 2 and manifest.get("mediaType", content) == content,
                "Unsupported schema or inconsistent media type")
        index = content in INDEXES
        require(index or content in IMAGES, "Unsupported media type")
        if index:
            require(isinstance(manifest["manifests"], list) and "layers" not in manifest, "Invalid image index")
            children = manifest["manifests"]
        else:
            require(isinstance(manifest["layers"], list) and "manifests" not in manifest, "Invalid image")
            children = [manifest["config"], *manifest["layers"]]
        count += len(children)
        require(count <= 4096, "Excessive descriptor count")
        for item in children:
            child, size = descriptor(item)
            key = (index, child, size, item["mediaType"])
            if key in seen:
                continue
            seen.add(key)
            if index:
                visit(child, depth + 1, size, item["mediaType"])
            elif copy:
                with tempfile.TemporaryFile() as blob:
                    source.read_blob(src, child, size, read, blob)
                    blob.seek(0)
                    target.push_blob(dst, child, size, write, blob)
            if not index:
                target.read_blob(dst, child, size, write)
        if copy:
            target.push_manifest(dst, ref, content, raw, write)
        require(target.manifest(dst, ref, write)[2] == raw, "Target manifest readback mismatch")

    visit(digest, 0)


def apply(plan, source, target):
    for item in plan["copies"]:
        repo, tag, digest = item["repository"], item["tag"], item["digest"]
        src = item["source"] + "/" + repo
        dst = item["target"] + "/" + repo
        root = plan["root"] + "/" + repo
        request = root if plan["mode"] == "flattened" else src
        copy = item["action"] == "copy"
        for name, info in plan["sources"].items():
            require(source.project(name) == info, "Source project changed")
        dest = plan["destinations"][item["target"]]
        require(target.project(item["target"]) == dest, "Destination project changed")
        grant = root_grant(source, plan, repo)
        read = grant if request == root else source.grant(request)
        write = target.grant(dst, write=True)
        require(source.resolve(src, tag) == digest, "Source tag moved")
        check_tag(source, request, tag, digest, read)
        require(target.resolve(dst, tag) == (None if copy else digest), "Destination changed")
        transfer(source, target, request, dst, digest, read, write, copy)
        if copy:
            require(target.project(item["target"]) == dest and target.resolve(dst, tag) is None,
                    "Destination changed during transfer")
            require(source.resolve(src, tag) == digest, "Source tag moved during transfer")
            fresh = root_grant(source, plan, repo)
            check_tag(source, request, tag, digest, fresh if request == root else source.grant(request))
            target.add_tag(dst, digest, tag)
        require(target.resolve(dst, tag) == digest, "Destination tag readback mismatch")
        check_tag(target, dst, tag, digest, write)


def execute(args):
    selection = settings(args)
    source = Harbor(args.source, args.source_auth, args.source_ca)
    target = Harbor(args.target, args.target_auth, args.target_ca)
    plan = make_plan(selection, source, target)
    approval = sha(json.dumps(plan, separators=(",", ":"), sort_keys=True).encode())[7:]
    if args.apply is not None:
        require(args.apply == approval, "Approval mismatch. Inspect a new plan before writing")
        apply(plan, source, target)
    return {"dry_run": args.apply is None, "approval": approval, "plan": plan}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("source", "target"):
        parser.add_argument("--" + name, required=True, help="Harbor HTTPS origin")
        parser.add_argument("--" + name + "-auth", required=True, type=Path, help="Private credentials JSON")
        parser.add_argument("--" + name + "-ca", type=Path, help="Custom PEM trust roots")
    parser.add_argument("--mode", choices=["local", "linked", "flattened"], required=True)
    parser.add_argument("--project", required=True, help="Source project at the root of the graph")
    parser.add_argument("--links", type=Path, help="Active linked project JSON")
    parser.add_argument("--destination", help="Target project for local or flattened mode")
    parser.add_argument("--map", action="append", default=[], metavar="FROM=TO", help="Each linked project mapping")
    repos = parser.add_mutually_exclusive_group(required=True)
    repos.add_argument("--repository", action="append", default=[], help="Relative repository path, repeatable")
    repos.add_argument("--all-repositories", action="store_true", help="Discover tagged repositories with --all-tags")
    tags = parser.add_mutually_exclusive_group(required=True)
    tags.add_argument("--tag", action="append", default=[], help="Exact tag in each repository, repeatable")
    tags.add_argument("--all-tags", action="store_true", help="Include all locally stored tags in each project")
    parser.add_argument("--apply", metavar="APPROVAL", help="Require an exact preview fingerprint before writing")
    os.umask(0o077)
    try:
        print(json.dumps(execute(parser.parse_args()), indent=2))
    except Refused as exc:
        sys.exit(str(exc))
    except (ValueError, TypeError, AttributeError, KeyError, OSError, OverflowError, RecursionError,
            http.client.HTTPException):
        sys.exit("Invalid configuration, credentials or response, or Harbor connection failed")


if __name__ == "__main__":
    main()
