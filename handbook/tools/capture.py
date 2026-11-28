#!/usr/bin/env python3
"""Capture real screens or command output from the scratch FreeBSD VM for the handbook.

    capture.py --name 02-list --cmd 'sh vbsd-install --list'
    capture.py --name 02-menu --tty --cmd 'sh vbsd-install --from ~/vbsd-src --dry-run' STEP...

Command captures run the command over ssh and save `$ command` followed by what it printed.
`--tty` runs it in a terminal (ssh -tt, the size set with --cols/--rows) and saves the final
screen as a person would see it, read through a terminal emulator.

STEPs for --tty: literal text to type, or ENTER ESC TAB BS UP DOWN LEFT RIGHT SPACE CTRLU,
WAIT=seconds, SHOW (save the screen at that point as NAME-<n>.txt instead of only at the end).

Captures are written to captures/NAME.txt and are never edited by hand. The only change made to
what the machine printed is the substitution table below, so that no real host name, account or
address of the test machine appears in the book. Needs: pip install pexpect pyte.
Prepared example router: `--local --env PATH=... --env FIXTURE=tools/fixtures/net` runs the real, current
program here with tools/fake-ssh standing in for ssh, so it reads a made-up router from files. Used where
the one-card test machine cannot show the screen (several cards, a pf.conf with rules); never for a screen
that changes anything, and the book says which captures are which.
Environment: HANDBOOK_HOST (required, user@address of the machine the programs run on). The names and
addresses of your own test machine go in tools/local-subst.tsv (not in git): one "PATTERN<TAB>REPLACEMENT"
per line, PATTERN a Python regular expression; lines starting with # are skipped.
"""
import argparse, os, re, subprocess, sys, time

HOST = os.environ.get("HANDBOOK_HOST", "")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "captures")

# What the test machine really is -> what the book says. Kept out of git: tools/local-subst.tsv.
def load_subst():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "local-subst.tsv")
    rules = []
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            pat, _, rep = line.partition("\t")
            rules.append((pat, rep))
    return rules

SUBST = load_subst()

def clean(text):
    """Apply the substitution table line by line, keeping table columns and box borders in place.
    When a replacement is shorter, the difference is added as spaces at the end of the word it is in;
    when longer, the spaces after that word are used up, but never the last one before the next word."""
    def fix(line):
        for pat, rep in SUBST:
            out, pos = "", 0
            for m in re.finditer(pat, line):
                if m.start() < pos:
                    continue
                new = m.expand(rep)
                diff = len(m.group(0)) - len(new)
                end = m.end()
                tail_end = line.find(" ", end)
                tail_end = len(line) if tail_end < 0 else tail_end
                out += line[pos:m.start()] + new + line[end:tail_end]
                pos = tail_end
                if diff > 0:
                    out += " " * diff
                elif diff < 0:
                    k = 0
                    # Only spaces of a run: the last one before the next word always stays.
                    while k < -diff and pos + 1 < len(line) and line[pos] == " " and line[pos + 1] == " ":
                        pos += 1
                        k += 1
            line = out + line[pos:]
        return line
    return "\n".join(fix(l).rstrip() for l in text.split("\n")).rstrip("\n") + "\n"

def save(name, text):
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(clean(text))
    print("wrote", os.path.normpath(path))

def run_cmd(a):
    cmd = f"export PATH=$PATH:$HOME/.cargo/bin; {a.cmd}"
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", HOST, cmd], capture_output=True, text=True, timeout=a.timeout, stdin=subprocess.DEVNULL)
    shown = a.shown or a.cmd
    save(a.name, f"$ {shown}\n" + r.stdout + r.stderr)

KEYS = {"ENTER": "\r", "ESC": "\x1b", "TAB": "\t", "BS": "\x7f", "UP": "\x1b[A", "DOWN": "\x1b[B", "RIGHT": "\x1b[C", "LEFT": "\x1b[D", "SPACE": " ", "CTRLU": "\x15"}

def run_tty(a):
    import pexpect, pyte
    screen = pyte.Screen(a.cols, a.rows)
    stream = pyte.ByteStream(screen)
    if a.local:
        env = dict(os.environ, TERM="xterm-256color", NO_COLOR="1", LC_ALL="C.UTF-8")
        for kv in a.env:
            k, v = kv.split("=", 1)
            env[k] = os.path.abspath(v) if k in ("FIXTURE", "HOME") else v
        child = pexpect.spawn("/bin/sh", ["-c", a.cmd], dimensions=(a.rows, a.cols), timeout=10, env=env)
    else:
        child = pexpect.spawn("ssh", ["-tt", "-q", "-o", "BatchMode=yes", HOST, f"export PATH=$PATH:$HOME/.cargo/bin; stty rows {a.rows} cols {a.cols}; {a.cmd}"], dimensions=(a.rows, a.cols), timeout=10)
    def pump(s):
        end = time.time() + s
        while time.time() < end:
            try:
                stream.feed(child.read_nonblocking(65536, timeout=0.1))
            except pexpect.TIMEOUT:
                pass
            except pexpect.EOF:
                return False
        return True
    def text():
        lines = [l.rstrip() for l in screen.display]
        while lines and not lines[-1]:
            lines.pop()
        return "\n".join(lines)
    n = 0
    pump(a.start_wait)
    for st in a.steps:
        if st.startswith("WAIT="):
            pump(float(st[5:]))
        elif st == "SHOW":
            n += 1
            save(f"{a.name}-{n}", text())
        elif st in KEYS:
            child.send(KEYS[st]); pump(0.7)
        else:
            for ch in st:
                child.send(ch); pump(0.03)
            pump(0.5)
    pump(1.5)
    save(a.name, f"$ {a.shown or a.cmd}\n" + text() if a.prompt else text())
    try:
        child.close(force=True)
    except Exception:
        pass

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--name", required=True)
    p.add_argument("--cmd", required=True)
    p.add_argument("--shown", help="the command line to show after `$` (default: --cmd)")
    p.add_argument("--tty", action="store_true")
    p.add_argument("--local", action="store_true", help="--tty: run the command on THIS machine (a program against a prepared example router, see fake-ssh)")
    p.add_argument("--env", action="append", default=[], help="--local: KEY=VALUE for the command (FIXTURE and HOME paths are made absolute)")
    p.add_argument("--prompt", action="store_true", help="--tty: put the `$ command` line above the screen")
    p.add_argument("--cols", type=int, default=100)
    p.add_argument("--rows", type=int, default=30)
    p.add_argument("--start-wait", type=float, default=2.5)
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("steps", nargs="*")
    a = p.parse_args()
    if not HOST and not (a.tty and a.local):
        sys.exit("capture.py: set HANDBOOK_HOST=user@address of the test machine (see tools/README.md)")
    (run_tty if a.tty else run_cmd)(a)
