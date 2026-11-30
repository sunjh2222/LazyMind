"""Exercise the installed Windows NSIS uninstaller and native update on a disposable runner."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
SMOKE = runpy.run_path(str(HERE / 'smoke-published-upgrade.py'))
FORMAT = runpy.run_path(str(HERE / 'verify-update-format.py'))
require, poll, read_json = (SMOKE[name] for name in ('require', 'poll', 'read_json'))
PURGE = '--purge-lazymind-local-data'


@contextmanager
def observe_handoff(active):
    observations = {}
    done = threading.Event()

    def sample():
        while not done.is_set():
            try:
                raw = active.read_bytes()
                if len(raw) <= 1024 * 1024:
                    record = json.loads(raw)
                    tx, phase = record.get('transactionId', ''), record.get('phase')
                    if record.get('mode') == 'windows-policy' and re.fullmatch(r'[a-f0-9]{32}', tx):
                        snapshots = observations.setdefault(tx, {})
                        if phase == 'installing' and record.get('handoffActor') and not record.get('windowsInstallVerified'):
                            snapshots.setdefault('claimed', raw)
                        if phase == 'activated' and record.get('windowsInstallVerified') is True:
                            snapshots.setdefault('activated', raw)
            except (OSError, ValueError, AttributeError, TypeError):
                pass
            done.wait(0.025)

    worker = threading.Thread(target=sample, daemon=True)
    worker.start()
    try:
        yield observations
    finally:
        done.set()
        worker.join()


def runtime_state(runtime, install, *, stopped=False):
    state = read_json(runtime / 'state/runtime-state.json')
    if (state.get('profile') != 'desktop' or Path(state.get('runtimeRoot', '')).resolve() != runtime
            or Path(state.get('resourcesRoot', '')).resolve() != install / 'resources/runtime'):
        return None
    if state.get('config', {}).get('maintenanceMode'):
        return None
    return state if state.get('overallStatus') == ('stopped' if stopped else 'ready') else None


def manager_command(install, runtime, owner, command, *arguments):
    resources = install / 'resources/runtime'
    return [
        str(resources / 'bin/local-runtime-manager.exe'), command, '--profile', 'desktop',
        '--repo-root', str(resources / 'app'), '--resources-root', str(resources),
        '--runtime-root', str(runtime), '--owner-token', owner, *arguments,
    ]


def stop_desktop(install, runtime, ready):
    command = manager_command(install, runtime, ready['ownerToken'], 'down')
    subprocess.run(command, capture_output=True, check=True, timeout=195)
    stop_script = r'''
$Image = $env:LM_TEST_APP
$Owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
foreach ($Process in @(Get-CimInstance Win32_Process -Filter "Name='LazyMindApp.exe'")) {
  if ($Process.ExecutablePath -ne $Image) { continue }
  $Current = Get-CimInstance Win32_Process -Filter ("ProcessId=" + $Process.ProcessId)
  if ($null -eq $Current -or $Current.ExecutablePath -ne $Image -or $Current.CreationDate -ne $Process.CreationDate) { continue }
  $Identity = Invoke-CimMethod -InputObject $Current -MethodName GetOwner
  if (($Identity.Domain + [char]92 + $Identity.User) -ine $Owner) { throw "Unexpected desktop owner" }
  $Handle = Get-Process -Id $Current.ProcessId -ErrorAction SilentlyContinue
  if ($null -eq $Handle -or $Handle.Path -ne $Image) { continue }
  Stop-Process -InputObject $Handle -Force -ErrorAction Stop
  if (-not $Handle.WaitForExit(15000)) { throw "The matched desktop process did not exit" }
}
if (@(Get-CimInstance Win32_Process -Filter "Name='LazyMindApp.exe'" | Where-Object ExecutablePath -eq $Image).Count) {
  throw "The test Desktop process did not stop"
}
'''
    FORMAT['run_powershell'](stop_script, {'LM_TEST_APP': str(install / 'LazyMindApp.exe')})
    return poll('A stopped desktop runtime', lambda: runtime_state(runtime, install, stopped=True))


def verify_install(install, record):
    FORMAT['verified_installed_manifest'](install / 'resources', record['release'])
    helper = install / 'resources/runtime/bin/lazymind-update-helper.exe'
    result = subprocess.run([str(helper), 'verify-identity'], capture_output=True, check=True, timeout=90)
    require(json.loads(result.stdout) == {'status': 'enabled', 'config': record['config']},
            'The installed program is not the tested signed release')


def reinstall(install, directory):
    require(not os.path.lexists(install), 'The program was not removed before reinstall')
    record, package, _, _ = FORMAT['release_inputs'](directory, False)
    require(record['config']['mode'] == 'windows-policy', 'Expected a Windows policy installer')
    FORMAT['run_windows_installer'](package, '/S --simple-install', timeout=1950)
    verify_install(install, record)
    return record


def uninstall(install, arguments):
    exe = FORMAT['read_plain_file'](install, 'Uninstall LazyMind.exe')
    FORMAT['run_windows_installer'](exe, arguments, timeout=300)
    require(not (install / 'LazyMind.exe').exists() and not exe.exists(), 'NSIS did not remove the program')
    FORMAT['remove_empty_install_tree'](install)


def restore_fixture(active, snapshot, runtime, install):
    require(runtime_state(runtime, install, stopped=True), 'Restore the verified test snapshot only when stopped')
    require(not os.path.lexists(active) and active.parent.is_dir(), 'A current transaction already exists')
    # Replay the exact verified activated bytes observed on this same runner.
    # The test never fabricates an actor, changes scope, or asserts a proof flag.
    with tempfile.NamedTemporaryFile(dir=active.parent, delete=False) as target:
        target.write(snapshot)
        filename = target.name
    try:
        os.rename(filename, active)
    finally:
        Path(filename).unlink(missing_ok=True)


def verify_maintenance_scope(helper, runtime, active, snapshot, archived):
    state = runtime / 'state/runtime-state.json'
    before = state.read_bytes()
    with tempfile.TemporaryDirectory(prefix='non-default-uninstall-') as directory:
        other_install = Path(directory) / 'LazyMind'
        other_install.mkdir()
        for arguments, missing in [((), True), (('--install-dir', str(other_install)), False)]:
            result = subprocess.run([str(helper), 'purge-uninstall-data', *arguments],
                                    capture_output=True, text=True, errors='replace', timeout=30)
            message = (result.stderr + result.stdout).lower()
            require(result.returncode != 0 and 'unsupported command' not in message
                    and (not missing or '--install-dir' in message),
                    'Maintenance CLI did not explicitly reject the missing or non-default installation directory')
            require(active.read_bytes() == snapshot and state.read_bytes() == before and not os.path.lexists(archived),
                    'A rejected maintenance command changed the active transaction or runtime data')


def main(args):
    require(sys.platform == 'win32' and os.environ.get('GITHUB_ACTIONS') == 'true'
            and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted',
            'Windows uninstall verification requires a disposable GitHub-hosted runner')
    require(args.report.parent.is_dir() and not args.report.exists(), 'Choose a new report file')
    base = Path(os.environ['LOCALAPPDATA']).resolve()
    runtime, updater, install = base / 'LazyMind', base / 'LazyMindUpdater', base / 'Programs/LazyMind'
    active = updater / 'native-v2/active.json'
    app = install / 'LazyMind.exe'
    require(not any(os.path.lexists(p) for p in (runtime, updater, install)), 'Only use a fresh Windows account')
    source, target = (read_json(directory / 'release.json')['config'] for directory in (args.source, args.target))
    require(source['mode'] == target['mode'] == 'windows-policy', 'Expected signed Windows policy packages')
    if not args.upgrade_only:
        require(args.maintenance_helper and args.maintenance_helper.is_file(),
                'Build and supply the isolated candidate installer-maintenance.exe')
    if args.fresh:
        fresh = read_json(args.fresh / 'release.json')['config']
        require(fresh['mode'] == 'windows-policy' and fresh['trustDomain'] != target['trustDomain'],
                'The separate fresh installer must use a different test trust domain')

    with tempfile.TemporaryDirectory() as directory:
        report = Path(directory) / 'upgrade.json'
        options = SimpleNamespace(source=args.source, target=args.target, app=app, report=report,
                                  runtime_root=None, policy_url=source['policyURL'], signer=source['signingIdentity'],
                                  selected=args.selected, provision_only=True)
        SMOKE['run'](options)
        options.provision_only = False
        with observe_handoff(active) as transactions:
            upgrade = SMOKE['run'](options, return_after_commit=True)

    marker = upgrade.pop('sourceDocumentMarker')
    tx = upgrade['committedTransaction']
    snapshots = transactions.get(tx, {})
    require(upgrade['commitVerified'] and set(snapshots) == {'claimed', 'activated'},
            'The real NSIS upgrade did not expose both pre-install claim and verified activation for the committed transaction')
    snapshot = snapshots['activated']
    intent = json.loads(snapshot)
    claimed = json.loads(snapshots['claimed'])
    archived = active.parent / ('uninstalled-' + tx + '.json')
    require(not os.path.lexists(archived), 'The automatic update unexpectedly archived its active transaction')
    require(intent['sourceReleaseId'] == source['releaseId'] and intent['targetReleaseId'] == target['releaseId']
            and intent['handoffActor'] == claimed['handoffActor']
            and Path(intent['runtimeRoot']).resolve() == runtime
            and Path(intent['installationRoot']).resolve() == install / 'resources/runtime',
            'The observed transaction belonged to another installation')
    results = {'upgrade': upgrade, 'claimedRecordSHA256': hashlib.sha256(snapshots['claimed']).hexdigest(),
               'activatedRecordSHA256': hashlib.sha256(snapshot).hexdigest()}
    if args.upgrade_only:
        return results

    before = runtime_state(runtime, install)
    require(before and before['config'].get('nativeCommittedTx') == tx, 'The signed B is not active')
    dataset = upgrade['datasetId']
    document = upgrade['documentId']
    original_document = ('Persisted knowledge document ' + marker + '\n').encode()

    with SMOKE['progress']('Retain stopped transaction and original data during NSIS uninstall'):
        stop_desktop(install, runtime, before)
        restore_fixture(active, snapshot, runtime, install)
        verify_maintenance_scope(args.maintenance_helper.resolve(), runtime, active, snapshot, archived)
        uninstall(install, '/S')
        require(active.read_bytes() == snapshot and runtime.is_dir() and not os.path.lexists(archived),
                'Default uninstall changed or removed the original transaction/data')
        reread = reinstall(install, args.target)
        owner = secrets.token_hex(16)
        cmd = manager_command(install, runtime, owner, 'update-bootstrap', '--action', 'inspect')
        result = subprocess.run(cmd, capture_output=True, check=True, timeout=180)
        inspection = json.loads(result.stdout)
        require(inspection.get('status') == 'maintenance_required' and inspection.get('transactionId') == tx,
                'Normal recovery inspection did not consume the preserved transaction')
        subprocess.Popen([str(app)])
        def recovered():
            ready = runtime_state(runtime, install)
            if (ready and ready['ownerToken'] != before['ownerToken'] and not os.path.lexists(active)
                    and ready['config'].get('nativeCommittedTx') == tx
                    and ready['config'].get('nativeCommittedReleaseId') == target['releaseId']):
                return ready
        after = poll('B recovers the retained transaction through the public launcher', recovered, 900)
        results['retain'] = {'transactionId': tx, 'releaseId': reread['config']['releaseId'], 'originalDocumentVerified': False}
        try:
            recovered_api = SMOKE['gateway_api'](after)
            results['retain']['originalDocumentVerified'] = SMOKE['find_upgrade_document'](
                recovered_api, dataset, marker, document, original_document)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
            results['retain']['documentReadErrorType'] = type(error).__name__

    with SMOKE['progress']('Purge the stopped transaction, then reinstall and boot normally'):
        stop_desktop(install, runtime, after)
        restore_fixture(active, snapshot, runtime, install)
        uninstall(install, '/S ' + PURGE)
        require(not any(os.path.lexists(p) for p in (runtime, active)), 'Explicit uninstall did not clear this runtime and its activated transaction')
        require(archived.read_bytes() == snapshot, 'Explicit uninstall did not archive the exact original transaction')
        fresh = reinstall(install, args.fresh or args.target)
        isolated_trust = fresh['config']['trustDomain'] != target['trustDomain']
        subprocess.Popen([str(app)])
        def fresh_ready():
            ready = runtime_state(runtime, install)
            if ready and not os.path.lexists(active) and not ready['config'].get('nativeCommittedTx'):
                return ready
        ready = poll('Fresh signed Desktop starts without the deleted transaction', fresh_ready, 900)
        SMOKE['gateway_api'](ready)('system-dependencies/python')
        results['purge'] = {'archivedTransactionId': tx, 'archivedRecordSHA256': hashlib.sha256(snapshot).hexdigest(),
                            'newReleaseId': fresh['config']['releaseId'], 'differentTrustDomain': isolated_trust}
        stop_desktop(install, runtime, ready)
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'target', 'report'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--fresh', type=Path, help='Optional separate signed release in another test trust domain')
    parser.add_argument('--maintenance-helper', type=Path, help='Newly built installer-maintenance executable for scoped CLI tests')
    parser.add_argument('--selected', choices=('none', 'rag', 'cluster', 'rag,cluster'), default='none')
    parser.add_argument('--upgrade-only', action='store_true', help='Prove the real nested upgrade without replaying the recorded fixture')
    options = parser.parse_args()
    result = main(options)
    passed = options.upgrade_only or result['retain']['originalDocumentVerified']
    with options.report.open('x', encoding='utf-8') as out:
        json.dump({'passed': passed, **result}, out)
    require(passed, 'The uninstall paths completed, but the retained knowledge document could not be verified')
