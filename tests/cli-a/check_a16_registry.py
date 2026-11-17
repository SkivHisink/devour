"""Verify A16 exact CTest bindings, aggregate dependencies and refusal controls."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

if not __debug__:
    sys.exit('RED: optimized Python would disable registry assertions')

EXACT={'cli-a16.linux-headless-graph','cli-a16.linux-platform-composition',
       'cli-a16.namespace-boundary','cli-a16.pty-contract','cli-a16.linux-registry'}

def discover_registry(build):
    # CTest --show-only writes LastTest.log even without executing a test.
    # Parse the real generated graph, with CTest's own logs in a private root.
    build=build.resolve(strict=True).as_posix()
    equals='='
    while ']'+equals+']' in build:
        equals+='='
    with tempfile.TemporaryDirectory(prefix='devour-a16-registry-') as temporary:
        scratch=Path(temporary)
        (scratch/'CTestTestfile.cmake').write_text(
            'subdirs(['+equals+'['+build+']'+equals+'])\n', encoding='utf-8')
        return subprocess.check_output(
            ['ctest','--test-dir',str(scratch),'--show-only=json-v1'],text=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True)
    p.add_argument('--source',type=Path,required=True)
    a=p.parse_args()
    path=a.source/'scripts/cli-a/verify-test-registry.py'
    spec=importlib.util.spec_from_file_location('a16_registry_verifier',path)
    verifier=importlib.util.module_from_spec(spec); spec.loader.exec_module(verifier)
    manifest=json.loads((a.source/'tests/cli-a/phase-a16.json').read_text())
    assert {t['name'] for t in manifest['tests']}==EXACT
    raw=discover_registry(a.build)
    registry=json.loads(raw)
    verified=verifier.verify(manifest,registry,a.source,a.build,Path(sys.executable))
    if set(verified)!=EXACT:
        raise AssertionError('verified registry differs from exact A16 names')
    graph=(a.build/'build.ninja').read_text()
    aggregate=next(line for line in graph.splitlines() if line.startswith('build devour_cli_a16_tests:'))
    dependencies=set(aggregate.split(': phony ',1)[1].split())
    for target in ['devour','devour-clientd','devour_a16_headless_link_probe',
                   'devour_linux_platform_composition_tests','devour_linux_terminal_fixture']:
        assert target in dependencies, 'aggregate omits '+target
    for mutation in ['missing','label','command','path-case','disabled','duplicate']:
        damaged=copy.deepcopy(registry)
        test=next(t for t in damaged['tests'] if t['name']=='cli-a16.pty-contract')
        if mutation=='missing': damaged['tests'].remove(test)
        elif mutation=='label': next(x for x in test['properties'] if x['name']=='LABELS')['value']=[]
        elif mutation=='command': test['command'].append('--unreviewed-control')
        elif mutation=='path-case': test['command'][1]=test['command'][1].replace('test-linux-terminal.py','TEST-linux-terminal.py')
        elif mutation=='disabled': test['properties'].append(dict(name='DISABLED',value=True))
        else: damaged['tests'].append(copy.deepcopy(test))
        try: verifier.verify(manifest,damaged,a.source,a.build,Path(sys.executable))
        except ValueError: pass
        else: raise AssertionError('registry mutation accepted: '+mutation)
    print('PASS: five exact A16 bindings, aggregate and six negative registry controls')

if __name__=='__main__':
    try: main()
    except (AssertionError,OSError,ValueError,subprocess.SubprocessError) as e: sys.exit('RED: '+str(e))
