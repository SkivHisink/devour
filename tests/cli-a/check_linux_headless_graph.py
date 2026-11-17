"""A16: inspect actual Linux ELF closures and generated linker maps."""
import argparse
import copy
import importlib.util
import tempfile
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if not __debug__:
    sys.exit('RED: optimized Python would disable evidence assertions')

FORBIDDEN = re.compile(r'(?:lib)?Qt6(?:Gui|Qml\w*|Quick\w*|Widgets|OpenGL\w*)', re.I)

def run(argv):
    p = subprocess.run([str(x) for x in argv], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=45)
    if p.returncode:
        raise AssertionError('command failed: %r\n%s' % (argv, p.stdout))
    return p.stdout

def headless(text):
    assert not FORBIDDEN.search(text), 'GUI Qt in headless closure: '+str(FORBIDDEN.search(text))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def linux_product_graph(contract, nodes):
    key, root = contract.link_block(nodes, 'devour')
    required = {'libdevour_product_tui.a', 'libftxui-component.a',
                'libftxui-dom.a', 'libftxui-screen.a'}
    libraries = root['variables'].get('LINK_LIBRARIES', '')
    linked = {Path(value.strip('"')).name for value in re.findall(r'"[^"]+"|\S+', libraries)}
    assert required <= linked, 'missing pinned static TUI dependency: '+str(sorted(required-linked))
    pending, visited, closure = [key], set(), []
    forbidden = re.compile(r'FakeControlServer|devour_fake_agent|tui[/\\]main[.]cpp|devour-tui-demo', re.I)
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        node = nodes.get(current)
        if not node:
            continue
        payload = current+' '+node['inputs']+' '+node['variables'].get('LINK_LIBRARIES', '')
        headless(payload)
        assert not forbidden.search(payload), 'fake/demo dependency in production closure: '+current
        closure.append(payload)
        pending.extend(value for value in node['inputs'].split(' ') if value not in ('|', '||'))
    assert 'TuiApplication.cpp' in '\n'.join(closure), 'missing compiled production TUI presentation'
    return key

def linux_tui_contract(source, build):
    # Reuse the complete original package/source/link/license assertions. The
    # A11 PE/COFF/static-MSVC-CRT assertions remain Windows artifact contracts.
    script = source/'tests/scripts/test_tui_build.py'
    spec = importlib.util.spec_from_file_location('a16_pinned_tui_package_contract', script)
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    package = contract.archive_receipt(source, build)
    graph = (build/'build.ninja').read_text(encoding='utf-8')
    nodes = contract.ninja_nodes(graph)
    root = linux_product_graph(contract, nodes)
    negative = []
    missing = copy.deepcopy(nodes)
    missing[root]['variables']['LINK_LIBRARIES'] = missing[root]['variables']['LINK_LIBRARIES'].replace(
        'libftxui-dom.a', 'removed-dom.a')
    mutations = [('missing-dom', missing)]
    tui = [key for key, value in nodes.items() if Path(key).name == 'libdevour_product_tui.a'
           and 'STATIC_LIBRARY_LINKER' in value['rule']]
    assert len(tui) == 1, 'missing or ambiguous actual production TUI archive'
    for value in ('FakeControlServer.cpp', 'libQt6Gui.so.6'):
        mutated = copy.deepcopy(nodes)
        mutated[tui[0]]['inputs'] += ' '+value
        mutations.append(('transitive-'+value, mutated))
    for label, mutated in mutations:
        try:
            linux_product_graph(contract, mutated)
        except AssertionError as error:
            negative.append(dict(control=label, rejected=True, reason=str(error)))
        else:
            raise AssertionError('Linux production graph mutation accepted: '+label)
    production = [source/'cli/main.cpp', source/'cli/TuiConsole.cpp']
    production += sorted((source/'tui').glob('*.cpp'))
    production += sorted((source/'tui').glob('*.h'))
    production += sorted((source/'tui/panels').glob('*.*'))
    forbidden = re.compile(r'FakeControlServer|demoPulse|setScenario|--demo|DEMO\s*[/:-]', re.I)
    for path in production:
        assert path.is_file(), str(path)
        assert not forbidden.search(path.read_text(encoding='utf-8-sig')), str(path)
    assert 'qmlimportscanner' not in graph.casefold(), 'directory-wide QML scanner in pure C++ graph'
    scanner = contract.scanner_receipt(source, build, graph)
    # Preserve A11's rejected --demo invocation with stdin held open. Private
    # temporary files avoid writes through the deliberately read-only source.
    binary = build/'devour'
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        child = subprocess.Popen([str(binary), '--demo'], stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
        try:
            code = child.wait(timeout=5)
            stdout.seek(0); stderr.seek(0)
            out, err = stdout.read(), stderr.read()
            assert code == 2, ('--demo', code, out, err)
            assert b'\x1b' not in out+err, 'ANSI with rejected redirected --demo'
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stdin.close()
    return dict(package=package, graph_negative_controls=negative, production_sources=len(production),
                qml_scanner=scanner, rejected_demo=dict(argv=['--demo'], exit=code, stdinHeldOpen=True,
                stdoutBytes=len(out), stderrBytes=len(err),
                outputSha256=hashlib.sha256(out+err).hexdigest()),
                reused_contract_sha256=digest(script), windows_artifact_contract='PE/COFF/static-MSVC-CRT stays WIN32-only')

def inspect(build, binary, archives):
    path=build/binary
    assert path.read_bytes()[:4] == b'\x7fELF', 'missing built Linux ELF: '+str(path)
    dynamic=run(['readelf','-d',path]); closure=run(['ldd',path])
    assert 'not found' not in closure, closure
    headless(dynamic); headless(closure)
    # Refusing production entries only need Core; GNU --as-needed may remove
    # Network until A17 composes a real runtime. The whole-archive probe resolves
    # the complete runtime/control graph and must retain Network.
    required=['libQt6Core.so.6']
    if binary=='devour_a16_headless_link_probe': required.append('libQt6Network.so.6')
    for name in required:
        assert name in closure, 'missing runtime dependency '+name
    linkmap=(build/(binary+'.map')).read_text(encoding='utf-8')
    headless(linkmap)
    for archive in archives:
        assert archive in linkmap, 'archive absent from actual link map: '+archive
    return dict(binary=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                dynamic=dynamic,ldd=closure,map_sha256=hashlib.sha256(linkmap.encode()).hexdigest())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True)
    p.add_argument('--gui-build',type=Path,required=True)
    p.add_argument('--report',type=Path)
    a=p.parse_args()
    assert sys.platform=='linux', 'Linux evidence requires Linux execution'
    discovery=json.loads((a.build/'client-runtime-discovery.json').read_text())
    assert discovery['noGuiTargets'] is True
    assert set(discovery['configuredComponents']) == {'Core','Network','DBus'}, discovery
    assert discovery['qtVersion']=='6.11.0', 'official pinned Qt 6.11.0 required'
    cache=(a.build/'CMakeCache.txt').read_text()
    assert 'DEVOUR_BUILD_GUI:BOOL=OFF' in cache
    assert 'DEVOUR_BUILD_CLIENT_CONSOLE:BOOL=ON' in cache
    assert 'VCPKG_TARGET_TRIPLET:STRING=x64-linux' in cache
    archives=['libdevour_client_runtime.a','libdevour_client_control.a']
    results=[inspect(a.build,name,archives) for name in
             ['devour','devour-clientd','devour_a16_headless_link_probe']]
    # Whole-archive proof resolves every production runtime/control member;
    # executing the existing A2 consumer only constructs counted inert services.
    run([a.build/'devour_a16_headless_link_probe'])
    gui_cache=(a.gui_build/'CMakeCache.txt').read_text()
    assert 'DEVOUR_BUILD_GUI:BOOL=ON' in gui_cache
    gui=a.gui_build/'qml/Devour'
    if not gui.is_file(): gui=a.gui_build/'Devour'
    assert gui.read_bytes()[:4]==b'\x7fELF', 'separate GUI binary not built'
    gui_closure=run(['ldd',gui]); assert 'not found' not in gui_closure
    assert FORBIDDEN.search(gui_closure), 'GUI negative control must contain real Qt GUI'
    try: headless(gui_closure)
    except AssertionError: pass
    else: raise AssertionError('actual GUI closure was accepted as headless')
    # The successful stage binds its exact source snapshot, resulting binary,
    # cache, invocation and raw log. A stale build/lint receipt cannot close H.
    lint=json.loads((a.gui_build/'cli-a16-qmllint-result.json').read_text())
    assert lint['target']=='all_qmllint' and lint['exit']==0
    source=Path(re.search(r'^CMAKE_HOME_DIRECTORY:INTERNAL=(.+)$',cache,re.M)[1])
    source_manifest=source/'out/diag/cli-a16/linux-source-manifest.json'
    assert lint['source_manifest_sha256']==digest(source_manifest)
    for item in json.loads(source_manifest.read_text())['files']:
        assert digest(source/item['path'])==item['sha256'], 'source changed after GUI build: '+item['path']
    assert lint['gui_binary_sha256']==digest(gui)
    assert lint['cmake_cache_sha256']==digest(a.gui_build/'CMakeCache.txt')
    assert lint['build_log_sha256']==digest(a.gui_build/'cli-a16-gui-build.log')
    assert lint['command']==['cmake','--build',str(a.gui_build),'--target','Devour','all_qmllint','--parallel','6']
    tui = linux_tui_contract(source, a.build)
    report=dict(status='PASS',headless=results,gui_binary=str(gui),gui_negative_rejected=True,qmllint=lint,tui=tui)
    if a.report:
        a.report.parent.mkdir(parents=True,exist_ok=True)
        a.report.write_text(json.dumps(report,indent=2)+'\n')
    print('PASS: pinned GUI-off runtime/control/daemon/console ELF and map closure; separate GUI + qmllint')

if __name__=='__main__':
    try: main()
    except (AssertionError,OSError,ValueError,subprocess.SubprocessError) as e:
        sys.exit('RED: '+str(e))
