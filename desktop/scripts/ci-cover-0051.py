"""Disposable GitHub-hosted Windows runner: released 0.0.51 -> candidate, same SQLite data."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import subprocess
import sys
import uuid
from contextlib import closing

OLD_SHA = "10fe8a63ce0410518ea9a5e6ee5a1b22971f017cef804745e6d0f5c1f10fc5fe"
PROFILE = "format-v2-e5f1ba46c439f67bda43648758f5e860cb9df417a634f789da7f7176c71fa5fc"


def require(ok, description):
    if not ok:
        raise RuntimeError(description)


def run(old, candidate, candidate_sha, version):
    require(sys.platform == "win32" and os.getenv("GITHUB_ACTIONS") == "true"
            and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted", "Requires a fresh GitHub Windows runner")
    require(tuple(map(int, version.split("."))) > (0, 0, 51), "Expected a newer Windows version")
    for package, sha in [(old, OLD_SHA), (candidate, candidate_sha)]:
        with package.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == sha.lower(), "Installer SHA mismatch")
    root = Path(os.environ["LOCALAPPDATA"]) / "LazyMind"
    require(not root.exists(), "Refusing to use an existing data directory")
    nsis = runpy.run_path("desktop/scripts/verify-update-format.py")
    install_dir = nsis["install_windows_default"](old)
    app = install_dir / "LazyMind.exe"
    manager = install_dir / "resources/runtime/bin/local-runtime-manager.exe"
    state_file = root / "state/runtime-state.json"

    def version_is(want):
        helper = manager.with_name("lazymind-update-helper.exe")
        result = subprocess.run([str(helper), "config"], capture_output=True, text=True, check=True)
        require(json.loads(result.stdout)["config"]["version"] == want, "Installed update helper version mismatch")
        require(app.is_file(), "Installed application missing")

    def state():
        s = json.loads(state_file.read_text(encoding="utf-8-sig"))
        require(Path(s["runtimeRoot"]).resolve() == root.resolve(), "Unexpected runtime root")
        return s

    def measure():
        s = state()
        # Suppress all owner tokens and runtime paths in reports and subprocess errors.
        proc = subprocess.run([str(manager), "update-state", "--profile", "desktop",
                               "--repo-root", s["repoRoot"], "--resources-root", s["resourcesRoot"],
                               "--runtime-root", str(root), "--owner-token", s["ownerToken"]],
                              capture_output=True, text=True, timeout=120)
        if proc.returncode:
            require("data_unknown" in proc.stderr, "Unexpected update-state failure")
            return "data_unknown"
        return json.loads(proc.stdout)["dataProfile"]

    print("Verifying the installed 0.0.51 and preparing a representative database", flush=True)
    version_is("0.0.51")
    subprocess.run(["node", "desktop/scripts/packaged-app-smoke.mjs", "--app", str(app),
                    "--runtime-root", str(root), "--platform", "win32", "--timeout-ms", "600000"],
                   check=True, timeout=900)
    s = state()
    require(s["overallStatus"] == "stopped" and not s["config"].get("maintenanceMode"),
            "Expected a normally started and stopped 0.0.51 before seeding data")
    core = Path(s["config"]["updateStorage"]["databases"]["core"]).resolve(strict=True)
    require(core.is_relative_to(root.resolve()) and core.name == "core.db", "Refusing unexpected test DB path")
    tag = uuid.uuid4().hex
    with closing(sqlite3.connect(core, timeout=30)) as db:
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Invalid initial database")
        db.execute("INSERT INTO reading_usage(user_id,category,source_sha256,charged_at) VALUES(?,?,?,CURRENT_TIMESTAMP)",
                   (tag, "test", tag * 2))
        # Produce the reported mixed layout only in this freshly installed disposable database.
        db.execute("PRAGMA writable_schema=ON")
        db.execute("UPDATE sqlite_schema SET sql=replace(sql,char(13)||char(10),char(10)) WHERE instr(sql,char(13)||char(10))>0")
        db.execute("PRAGMA writable_schema=OFF")
        db.commit()
    require(measure() == PROFILE, "Released updater did not recognize the canonical LF control")
    with closing(sqlite3.connect(core, timeout=30)) as db:
        db.execute("PRAGMA writable_schema=ON")
        db.execute("""UPDATE sqlite_schema SET sql=replace(sql,char(10),char(13)||char(10))
                      WHERE rowid IN (SELECT rowid FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'
                      AND instr(sql,char(10))>0 ORDER BY type,name LIMIT 168)""")
        db.execute("PRAGMA writable_schema=OFF")
        db.commit()

    def snapshot(path):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Database integrity failure")
            require(db.execute("SELECT count(*) FROM reading_usage WHERE user_id=? AND source_sha256=?",
                               (tag, tag * 2)).fetchone() == (1,), "Original application row missing")
            require(db.execute("SELECT count(*) FROM sqlite_schema WHERE instr(sql,char(13)||char(10))>0").fetchone()
                    == (168,), "Unexpected CRLF layout")
            return [db.execute(q).fetchall() for q in (
                "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name",
                "SELECT version,dirty FROM schema_migrations",
                "SELECT version,name FROM schema_migration_history ORDER BY version")]

    before = snapshot(core)
    require(measure() == "data_unknown", "Old installed updater did not reproduce the failure")
    print("0.0.51 reproduced data_unknown; starting the in-place upgrade", flush=True)
    nsis["run_windows_installer"](candidate, "/S --full-install", timeout=1950)
    version_is(version)
    current = Path(state()["config"]["updateStorage"]["databases"]["core"]).resolve(strict=True)
    require(current == core and snapshot(current) == before, "Original schema, history or data path changed")
    smoke = runpy.run_path("desktop/scripts/smoke-published-upgrade.py")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    subprocess.Popen([str(app), "--remote-debugging-address=127.0.0.1",
                      "--remote-debugging-port=" + str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    smoke["poll"]("upgraded runtime ready", lambda: state()["overallStatus"] == "ready" and not state()["config"].get("maintenanceMode"), 900)
    require(measure() == PROFILE, "Installed candidate rejected the preserved mixed database")
    with smoke["poll"]("upgraded renderer", lambda: smoke["renderer"](port, version)) as ws:
        decision = smoke["evaluate"](ws, "window.lazymindDesktop.updateCheck()", 180)
    require(decision["currentVersion"] == version and decision["phase"] in ("up_to_date", "available"),
            "Installed renderer update check failed: " + str(decision.get("phase")) + "/" + str(decision.get("reason")))
    require(snapshot(current) == before, "Database changed after the application update check")
    print(json.dumps(dict(updateCheck=decision["phase"], updateReason=decision.get("reason"), source="0.0.51", target=version, crlfDefinitions=168, originalRowPreserved=True,
                          migrationHistoryPreserved=True, integrityCheck="ok", dataProfile=PROFILE)))


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3], sys.argv[4])
