"""Read-only production graph and redirected console contract; never opens a tty.

The only child is the built CLI, with pipe stdin deliberately kept open and
CREATE_NO_WINDOW. A passing child must return without reading stdin or attaching
to the runtime. Native console, daemon and OS acceptance belongs to A12.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def check(source, build, binary):
    graph = (build / 'build.ninja').read_text(encoding='utf-8-sig')
    link = re.search(r'^build devour\.exe:.*\n(?:(?:  .*|)\n)*', graph, re.M)
    assert link, 'missing built product console link'
    assert 'devour_product_tui.lib' in link[0], 'product executable has no product TUI'
    production = [source / 'cli/main.cpp', source / 'cli/TuiConsole.cpp']
    production += sorted((source / 'tui').glob('*.cpp'))
    production += sorted((source / 'tui').glob('*.h'))
    production += sorted((source / 'tui/panels').glob('*.*'))
    forbidden = re.compile(r'FakeControlServer|demoPulse|setScenario|--demo|DEMO\s*[/:-]', re.I)
    for path in production:
        assert path.is_file(), str(path)
        assert not forbidden.search(path.read_text(encoding='utf-8-sig')), str(path)
    assert 'qmlimportscanner' not in graph.casefold(), 'directory-wide QML scanner in pure C++ graph'
    captures = []
    for arguments in [[], ['--tui'], ['--demo']]:
        with tempfile.TemporaryDirectory(dir=source / 'out/diag/tmp') as directory:
            # Files remain redirected and avoid a full Windows pipe blocking a
            # help writer while the parent deliberately keeps stdin open.
            with (Path(directory) / 'stdout').open('w+b') as stdout, (Path(directory) / 'stderr').open('w+b') as stderr:
                child = subprocess.Popen([str(binary)] + arguments, stdin=subprocess.PIPE,
                                         stdout=stdout, stderr=stderr,
                                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                try:
                    # Do not communicate(), send bytes or close stdin before
                    # exit: an input read remains blocked and fails this gate.
                    code = child.wait(timeout=5)
                    stdout.seek(0); stderr.seek(0)
                    out, err = stdout.read(), stderr.read()
                    assert code == 2, (arguments, code, out, err)
                    assert b'\x1b' not in out + err, (arguments, 'ANSI with redirected output')
                    captures.append({'argv': arguments, 'exit': code, 'stdoutBytes': len(out),
                                     'stderrBytes': len(err), 'stdinHeldOpen': True})
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
                    child.stdin.close()
    print(json.dumps({'productionSources': len(production), 'redirected': captures,
                      'nativeTerminal': 'A12 NOT_EXECUTED'}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    check(args.source.resolve(), args.build.resolve(), args.binary.resolve())
