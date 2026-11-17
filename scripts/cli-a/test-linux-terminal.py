#!/usr/bin/env python3
"""A16 native Linux PTY matrix around the real product plain/TUI frontend.

The test-only driver injects a framed fake control model through the existing
ControlClientOptions seam. No native endpoint, owner, agent or store is opened.
The product binary is also checked with redirected stdin kept open. This gate
does not claim A17 Linux UID/grants/agent parity or later terminal acceptance.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import time


MAX_OUTPUT = 4 * 1024 * 1024
START_TIMEOUT = 12
EXIT_TIMEOUT = 8
ALT_ON = b"\x1b[?1049h"
ALT_OFF = b"\x1b[?1049l"
PASTE_ON = b"\x1b[?2004h"
PASTE_OFF = b"\x1b[?2004l"
SGR = re.compile(rb"\x1b\[([0-9;:]*)m")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def color_sequences(output):
    colors = []
    for match in SGR.finditer(output):
        values = [int(value) for value in re.split(rb"[;:]", match[1]) if value]
        if any(30 <= value <= 37 or 40 <= value <= 47 or 90 <= value <= 107 or value in (38, 48)
               for value in values):
            colors.append(match[0])
    return colors


def child_environment(term="xterm-256color", no_color=None):
    environment = os.environ.copy()
    environment.update(TERM=term, COLORTERM="truecolor", LANG="C.UTF-8", LC_ALL="C.UTF-8")
    environment.pop("NO_COLOR", None)
    if no_color is not None:
        environment["NO_COLOR"] = no_color
    # A real controlling PTY is required; a GUI platform must never be opened.
    environment["QT_QPA_PLATFORM"] = "offscreen"
    return environment


def receipt_from_fd(descriptor):
    os.set_blocking(descriptor, False)
    chunks = []
    while True:
        try:
            value = os.read(descriptor, 4096)
        except BlockingIOError:
            break
        if not value:
            break
        chunks.append(value)
        require(sum(map(len, chunks)) < 8192, "oversized fixture receipt")
    data = b"".join(chunks)
    require(data.endswith(b"\n") and data.count(b"\n") == 1, "missing exact post-exit fixture receipt")
    result = json.loads(data)
    require(result.get("schema") == 1 and result.get("fakeControlOnly") is True
            and result.get("contractOnlyPeer") is True
            and result.get("productEntry") == "cli::runProductConsole", "wrong fixture receipt")
    require(result.get("mutationAttempts") == 0, "frontend input or detach attempted a mutation RPC")
    require(result.get("mutations") == 0, "fake protocol accepted a mutation RPC")
    require(result.get("active") == 0 and result.get("opens") == result.get("detaches"),
            "frontend failed to detach all fake channels")
    return result


class PtyChild:
    def __init__(self, binary, arguments=(), *, term="xterm-256color", no_color=None, size=(100, 30)):
        import fcntl
        import pty
        import termios

        self.fcntl, self.termios = fcntl, termios
        self.master, self.slave = pty.openpty()
        self.output = bytearray()
        self.receipt = None
        self.before = termios.tcgetattr(self.slave)
        self.resize(*size)
        self.result_read, result_write = os.pipe()
        environment = child_environment(term, no_color)
        environment["DEVOUR_A16_RESULT_FD"] = str(result_write)

        def controlling_terminal():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        try:
            self.child = subprocess.Popen(
                [str(binary), "--lang", "en", "--mouse", "off", *arguments],
                stdin=self.slave, stdout=self.slave, stderr=self.slave,
                env=environment, pass_fds=(result_write,), preexec_fn=controlling_terminal,
            )
        except BaseException:
            for descriptor in (self.master, self.slave, self.result_read):
                os.close(descriptor)
            raise
        finally:
            os.close(result_write)
        os.set_blocking(self.master, False)

    def resize(self, columns, rows):
        self.fcntl.ioctl(self.slave, self.termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        if hasattr(self, "child"):
            os.killpg(self.child.pid, signal.SIGWINCH)

    def read(self, duration=0.1):
        import errno
        import select

        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.master], [], [], min(0.05, max(0, deadline - time.monotonic())))
            if not ready:
                continue
            try:
                chunk = os.read(self.master, 65536)
            except BlockingIOError:
                continue
            except OSError as error:
                if error.errno == errno.EIO and self.child.poll() is not None:
                    break
                raise
            if not chunk:
                break
            self.output.extend(chunk)
            require(len(self.output) <= MAX_OUTPUT, "unbounded terminal output")

    def until(self, marker, start=0, timeout=START_TIMEOUT):
        deadline = time.monotonic() + timeout
        while marker not in self.output[start:]:
            self.read()
            if marker in self.output[start:]:
                return
            require(self.child.poll() is None, f"terminal exited before {marker!r}: {self.child.returncode}")
            require(time.monotonic() < deadline, f"terminal did not produce {marker!r}")

    def send(self, value):
        offset = 0
        deadline = time.monotonic() + EXIT_TIMEOUT
        while offset < len(value):
            try:
                offset += os.write(self.master, value[offset:])
            except BlockingIOError:
                self.read(0.02)
                require(time.monotonic() < deadline, "terminal stopped accepting bounded test input")

    def command(self, command):
        self.send(command.encode("utf-8") + b"\r")
        self.read(0.30)  # The production Return/burst quiet fence is 80 ms.

    def finish(self, *, exit_code=0, fullscreen=False, interactive=True):
        deadline = time.monotonic() + EXIT_TIMEOUT
        while self.child.poll() is None and time.monotonic() < deadline:
            self.read()
        require(self.child.poll() == exit_code, f"unexpected terminal exit: {self.child.poll()}")
        self.read(0.15)
        after = self.termios.tcgetattr(self.slave)
        require(after == self.before, "terminal termios bytes were not restored exactly")
        self.receipt = receipt_from_fd(self.result_read)
        require(self.receipt["exit"] == exit_code, "fixture receipt exit mismatch")
        require(self.receipt["reads"] > 0 if interactive else self.receipt["opens"] == 0,
                "interactive case missed fake model, or non-interactive guard opened a channel")
        output = bytes(self.output)
        if fullscreen:
            require(ALT_ON in output and ALT_OFF in output, "alternate screen was not entered/restored")
            require(PASTE_ON in output and PASTE_OFF in output, "bracketed paste mode was not restored")
            require(output.rfind(ALT_OFF) > output.rfind(ALT_ON), "alternate screen restoration order")
            require(output.rfind(PASTE_OFF) > output.rfind(PASTE_ON), "bracketed paste restoration order")
        else:
            require(b"\x1b" not in output, "plain/non-interactive case emitted ANSI")
        # These exact hostile metadata sequences must never reach the terminal.
        for forbidden in (b"\x1b]0;A16_OSC", b"\x1b[31mRED", b"\x07", b"\x1bPA16_DCS"):
            require(forbidden not in output, f"unsafe metadata control reached terminal: {forbidden!r}")
        return {"exit": exit_code, "receipt": self.receipt, "termiosExact": True,
                "outputBytes": len(output), "outputSha256": hashlib.sha256(output).hexdigest()}

    def close(self):
        if self.child.poll() is None:
            # Timeout cleanup is never interpreted as terminal-restoration proof.
            os.killpg(self.child.pid, signal.SIGKILL)
            self.child.wait(timeout=5)
        for descriptor in (self.master, self.slave, self.result_read):
            os.close(descriptor)


def pty_case(binary, name, arguments, action, *, fullscreen, term="xterm-256color", no_color=None,
             size=(100, 30), expected_color=None, report_dir=None):
    terminal = PtyChild(binary, arguments, term=term, no_color=no_color, size=size)
    try:
        terminal.until(b"a16-entry" if fullscreen else b"devour> ")
        if fullscreen:
            require(ALT_ON in terminal.output, "fullscreen did not use actual product TUI")
        else:
            require(b"Devour plain console" in terminal.output, "fallback did not use actual product plain console")
            current = terminal.termios.tcgetattr(terminal.slave)
            require(not (current[3] & (terminal.termios.ECHO | terminal.termios.ICANON)),
                    "plain console did not disable echo and canonical input")
        action(terminal)
        result = terminal.finish(fullscreen=fullscreen)
        if expected_color is not None:
            require(bool(color_sequences(terminal.output)) == expected_color, f"{name}: incorrect SGR color policy")
        if "--ascii" in arguments:
            text = terminal.output.decode("utf-8", errors="strict")
            require(not any(0x2500 <= ord(character) <= 0x257f for character in text),
                    "ASCII frontend emitted Unicode box drawing")
        result.update(name=name, argv=list(arguments), term=term, noColor=no_color,
                      size=list(size), fullscreen=fullscreen)
        return result
    finally:
        if report_dir:
            (report_dir / f"{name}.pty.bin").write_bytes(terminal.output)
        terminal.close()


def quit_plain(terminal):
    terminal.command("/entry")
    terminal.until(b"A16-LABEL")
    terminal.command("/quit")


def plain_rejections(terminal):
    terminal.command("/entry")
    terminal.until(b"A16-LABEL")
    for burst in (b"/connect\nsubmit\n", b"\x1b[200~/connect\nsubmit\n\x1b[201~",
                  b"/connect\x01\n", b"\xc0\xaf\n", b"x" * 65537 + b"\n"):
        start = len(terminal.output)
        terminal.send(burst)
        terminal.until(b"input_refused:", start)
        terminal.read(0.15)
    require(b"/connect" not in terminal.output,
            "hidden plain input was echoed")
    terminal.command("/quit")


def quit_tui(terminal):
    terminal.command("/quit")


def tui_input_resize(terminal):
    terminal.command("/entry")
    terminal.until(b"A16-LABEL")
    terminal.resize(80, 24)
    terminal.read(0.4)
    require(terminal.child.poll() is None, "resize detached product console")
    terminal.resize(60, 18)
    terminal.read(0.4)
    require(terminal.child.poll() is None, "compact resize detached product console")
    terminal.resize(120, 36)
    terminal.read(0.4)
    start = len(terminal.output)
    terminal.send(b"\x1b[200~/connect\n/disconnect\n\x1b[201~")
    terminal.until(b"Multiline paste needs review", start)
    terminal.send(b"\x03")  # Cancel paste review, without approving a command.
    terminal.read(0.25)
    terminal.command("/home")
    terminal.command("/quit")


def detach_control(control):
    def action(terminal):
        terminal.send(control)
    return action


def detach_sigterm(terminal):
    os.kill(terminal.child.pid, signal.SIGTERM)


def redirected_case(binary, arguments, name, *, fake, split_output=False, tty_output=False, report_dir=None):
    require(not (split_output and tty_output), "redirected case requires at least one non-tty stream")
    result_read, result_write = os.pipe()
    environment = child_environment()
    environment["DEVOUR_A16_RESULT_FD"] = str(result_write)
    master = slave = None
    if split_output or tty_output:
        import pty
        master, slave = pty.openpty()
    # Output files prevent blocking while stdin remains deliberately open.
    import tempfile
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        child = None
        try:
            child = subprocess.Popen([str(binary), *arguments], stdin=slave if split_output else subprocess.PIPE,
                                     stdout=slave if tty_output else stdout, stderr=stderr,
                                     env=environment, pass_fds=(result_write,))
            os.close(result_write)
            result_write = None
            code = child.wait(timeout=5)
            require(code == 2, f"{name}: redirected invocation did not exit 2 while stdin stayed open")
            stdout.seek(0)
            stderr.seek(0)
            output = stdout.read(MAX_OUTPUT + 1) + stderr.read(MAX_OUTPUT + 1)
            if tty_output:
                os.set_blocking(master, False)
                while True:
                    try:
                        chunk = os.read(master, 65536)
                    except BlockingIOError:
                        break
                    if not chunk:
                        break
                    output += chunk
                    require(len(output) <= MAX_OUTPUT, f"{name}: PTY stdout overflow")
            require(len(output) <= MAX_OUTPUT and b"\x1b" not in output, f"{name}: redirected ANSI or overflow")
            receipt = receipt_from_fd(result_read) if fake else None
            if receipt:
                require(receipt["opens"] == 0 and receipt["exit"] == 2, "no-tty guard performed discovery")
            if report_dir:
                (report_dir / f"{name}.redirected.bin").write_bytes(output)
            return {"name": name, "argv": list(arguments), "exit": code, "stdinHeldOpen": True,
                    "stdinTty": split_output, "stdoutTty": tty_output, "receipt": receipt,
                    "outputBytes": len(output), "outputSha256": hashlib.sha256(output).hexdigest()}
        finally:
            if child is not None:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                if child.stdin:
                    child.stdin.close()
            for descriptor in (result_read, result_write, master, slave):
                if descriptor is not None:
                    os.close(descriptor)


def matrix(binary, product_binary, report):
    require(sys.platform.startswith("linux"), "cli-a16.pty-contract requires native Linux; no skip admission")
    for path in (binary, product_binary):
        require(path.is_file() and os.access(path, os.X_OK), f"missing executable: {path}")
        with path.open("rb") as stream:
            require(stream.read(4) == b"\x7fELF", f"expected Linux ELF executable: {path}")
    report_dir = None
    if report:
        report.parent.mkdir(parents=True, exist_ok=True)
        report_dir = report.with_suffix(".raw")
        report_dir.mkdir(exist_ok=True)
    cases = []

    def run(name, arguments, action, **options):
        result = pty_case(binary, name, arguments, action, report_dir=report_dir, **options)
        cases.append(result)
        print(f"PASS {name}", flush=True)

    run("pty-auto", [], quit_tui, fullscreen=True, expected_color=True)
    run("plain", ["--plain"], quit_plain, fullscreen=False)
    run("dumb", [], quit_plain, fullscreen=False, term="dumb")
    run("small-fallback", [], quit_plain, fullscreen=False, size=(59, 17))
    run("no-color", [], quit_tui, fullscreen=True, no_color="1", expected_color=False)
    run("color-never", ["--color", "never"], quit_tui, fullscreen=True, expected_color=False)
    run("color-always", ["--color", "always"], quit_tui, fullscreen=True,
        no_color="1", expected_color=True)
    run("ascii", ["--ascii", "--color", "never"], quit_tui, fullscreen=True, expected_color=False)
    run("plain-input-rejections", ["--plain"], plain_rejections, fullscreen=False)
    run("tui-input-resize", [], tui_input_resize, fullscreen=True)
    run("plain-ctrl-c", ["--plain"], detach_control(b"\x03"), fullscreen=False)
    run("plain-ctrl-d", ["--plain"], detach_control(b"\x04"), fullscreen=False)
    run("tui-ctrl-c", [], detach_control(b"\x03"), fullscreen=True)
    run("tui-ctrl-d", [], detach_control(b"\x04"), fullscreen=True)
    run("tui-sigterm", [], detach_sigterm, fullscreen=True)
    for fake, path, prefix in ((True, binary, "fixture"), (False, product_binary, "product")):
        for arguments, suffix in (([], "bare"), (["--tui"], "tui"), (["--plain"], "plain")):
            result = redirected_case(path, arguments, f"{prefix}-no-tty-{suffix}", fake=fake, report_dir=report_dir)
            cases.append(result)
            print(f"PASS {result['name']}", flush=True)
        cases.append(redirected_case(path, [], f"{prefix}-redirected-stdout", fake=fake,
                                     split_output=True, report_dir=report_dir))
        cases.append(redirected_case(path, [], f"{prefix}-redirected-stdin", fake=fake,
                                     tty_output=True, report_dir=report_dir))
    result = {"schema": "devour.cli-a16.terminal.v1", "status": "PASS", "platform": sys.platform,
              "fixture": str(binary), "product": str(product_binary),
              "fixtureSha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "productSha256": hashlib.sha256(product_binary.read_bytes()).hexdigest(),
              "cases": cases, "caseCount": len(cases), "controlModel": "in-process fake only",
              "nativeLinuxUidAgentParity": "unsupported until A17"}
    if report:
        report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="test-only LinuxTerminalFixture executable")
    parser.add_argument("--product-binary", type=Path, required=True, help="actual headless devour executable")
    parser.add_argument("--report", type=Path)
    arguments = parser.parse_args()
    matrix(arguments.binary.resolve(), arguments.product_binary.resolve(), arguments.report.resolve() if arguments.report else None)


if __name__ == "__main__":
    main()
