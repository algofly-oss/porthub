"""Run an isolated htop and apply newline-delimited PTY window sizes from stdin."""
import fcntl
import json
import os
import pty
import selectors
import signal
import struct
import sys
import tempfile
import termios


def resize(master, columns, rows):
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))


def main():
    master, slave = pty.openpty()
    resize(master, 90, 24)
    with tempfile.TemporaryDirectory() as config:
        child = os.fork()
        if child == 0:
            os.close(master)
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            for fd in (0, 1, 2):
                os.dup2(slave, fd)
            os.close(slave)
            os.environ.update(TERM="xterm-256color", LC_ALL="C", XDG_CONFIG_HOME=config)
            os.execvp("htop", ["htop", "-d", "2", "-p", str(os.getpid())])
        os.close(slave)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(master, selectors.EVENT_READ)
                selector.register(0, selectors.EVENT_READ)
                while True:
                    for key, _ in selector.select():
                        if key.fd == master:
                            sys.stdout.buffer.write(os.read(master, 65536))
                            sys.stdout.buffer.flush()
                        else:
                            line = sys.stdin.buffer.readline()
                            if not line:
                                return
                            size = json.loads(line)
                            resize(master, size["cols"], size["rows"])
        finally:
            os.close(master)
            os.kill(child, signal.SIGTERM)
            os.waitpid(child, 0)


if __name__ == "__main__":
    main()
