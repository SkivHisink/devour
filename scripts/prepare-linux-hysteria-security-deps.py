#!/usr/bin/env python3
"""Stage the pinned security dependencies over the Linux Hysteria routing source."""

import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile


def stage_dependencies(base, target, module_archives, go, record):
    """Create a fresh vendored Linux source tree using verified local archives."""
    helpers = runpy.run_path(str(Path(__file__).with_name("prepare-windows-engine-security-deps.py")))
    reviewed = json.loads(record.read_text(encoding="utf-8"))
    modules = reviewed["modules"]
    sha256_file = helpers["sha256_file"]
    if modules != helpers["MODULES"] or sha256_file(go) != reviewed["goExeSha256"]:
        raise RuntimeError("Linux Hysteria dependency record differs from the module or toolchain inputs")
    pion_module = helpers["PION"]
    archives = {}
    for module, entry in modules.items():
        archive = module_archives / module / (entry["version"] + ".zip")
        if archive.is_symlink() or sha256_file(archive) != entry["zipSha256"]:
            raise RuntimeError(f"Hysteria module archive differs from the reviewed input: {module}")
        archives[module] = archive
    pion_archive = module_archives / "pion-dtls-upstream.tar.gz"
    if pion_archive.is_symlink() or sha256_file(pion_archive) != modules[pion_module]["upstreamSource"]["sha256"]:
        raise RuntimeError("Hysteria Pion source archive differs from the reviewed input")
    pion_sources = helpers["pion_upstream_sources"](pion_archive)

    omitted = {"vendor/modules.txt"} | {"vendor/" + module for module in modules}

    def exclude_replaced_dependencies(directory, names):
        relative = Path(directory).relative_to(base)
        return [name for name in names if (relative / name).as_posix() in omitted]

    environment = {
        "PATH": os.defpath,
        "GOENV": "off",
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
        "GOPROXY": "off",
        "GOSUMDB": "sum.golang.org",
    }
    if target.exists() or target.is_symlink():
        raise FileExistsError(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hysteria-dependencies-", dir=target.parent) as scratch:
        staged = Path(scratch) / target.name
        shutil.copytree(base, staged, ignore=exclude_replaced_dependencies)
        helpers["rewrite_vendor"](base, staged, modules, archives, pion_sources)
        helpers["rewrite_go_mod_files"](base, staged, set(modules), go, environment)
        staged.rename(target)
