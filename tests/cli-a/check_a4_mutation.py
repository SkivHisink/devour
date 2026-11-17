"""Run the unchanged writer assertions, then the compiled production mutant.

Neither child may access production roots or construct native dependencies.
This wrapper preserves their raw output and failures; it does not interpret
PASS strings or invert an arbitrary failing process into success.
"""
import argparse
import pathlib
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--normal", required=True, type=pathlib.Path)
    parser.add_argument("--mutant", required=True, type=pathlib.Path)
    args = parser.parse_args()
    for kind, executable in (("original production", args.normal),
                             ("generated production mutant", args.mutant)):
        print("A4 ownership control: " + kind, flush=True)
        try:
            completed = subprocess.run([str(executable), "ownership"], check=False,
                                       timeout=25)
        except (OSError, subprocess.TimeoutExpired) as error:
            print("FAIL A4 ownership control: " + str(error), file=sys.stderr)
            return 1
        if completed.returncode:
            print("FAIL A4 ownership control: %s exited %d" %
                  (kind, completed.returncode), file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
