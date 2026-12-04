"""Exercise the gateway's remote scripts against a real tmux server and PTYs."""
import os
from pathlib import Path
import pty
import select
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "crates/porthub-api/src/registered_ssh"


@unittest.skipUnless(shutil.which("tmux") and shutil.which("bash"), "needs Bash and tmux")
class TmuxResumeTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.sock = str(self.home / "custom socket")
        self.children = []
        self.addCleanup(self.cleanup_children)
        self.addCleanup(self.tmux, "kill-server")
        # Confirm user startup runs and even a profile resetting PATH retains the wrapper.
        (self.home / ".bash_profile").write_text('PATH=/usr/bin:/bin; export PATH\n')

    def cleanup_children(self):
        for pid, fd in self.children:
            os.close(fd)
            os.waitpid(pid, 0)

    def tmux(self, *args):
        return subprocess.run(["tmux", "-S", self.sock, *args], capture_output=True, text=True)

    def start(self, pane):
        script = (SOURCE / "tmux-bootstrap.sh").read_text().replace("PH_NAMESPACE", pane)
        script = script.replace("PH_WRAPPER", (SOURCE / "tmux-wrapper.sh").read_text())
        pid, fd = pty.fork()
        if pid == 0:
            for var in ("TMUX", "TMUX_PANE", "PH_TMUX_REATTACH"):
                os.environ.pop(var, None)
            os.environ.update(SHELL=shutil.which("bash"), HOME=str(self.home),
                              HISTFILE="/dev/null", TERM="xterm-256color")
            os.execv("/bin/sh", ["sh", "-c", script])
        self.children.append((pid, fd))
        return pid, fd

    def lose(self, terminal):
        pid, fd = terminal
        os.close(fd)
        os.waitpid(pid, 0)
        self.children.remove(terminal)

    def marker(self, pane):
        root = self.home / ".porthub-tmux" / pane
        return root / (root / "current").read_text().strip() / "state"

    def wait_for(self, condition):
        for _ in range(250):
            # A browser continuously consumes PTY output. In particular, macOS's
            # small PTY buffer can block the shell before it reaches the hook.
            for _, fd in self.children:
                for _ in range(16):
                    if not select.select([fd], [], [], 0)[0]:
                        break
                    try:
                        if not os.read(fd, 65536):
                            break
                    except OSError:
                        break
            try:
                if condition():
                    return
            except FileNotFoundError:
                pass
            time.sleep(.02)
        self.fail("condition timed out")

    def active(self, pane):
        script = (SOURCE / "tmux-status.sh").read_text().replace("PH_NAMESPACE", pane).replace("PH_SCROLL", "0")
        env = {**os.environ, "HOME": str(self.home)}
        return subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True).stdout == "active\n"

    def test_manual_sessions(self):
        pane = "test-workspace-a"
        other = "test-workspace-b"
        terminal = self.start(pane)
        self.wait_for(lambda: self.marker(pane).parent.is_dir())
        self.assertFalse(self.active(pane))
        command = "tmux -S " + shlex.quote(self.sock) + " new-session -s first\n"
        os.write(terminal[1], command.encode())
        self.wait_for(lambda: "|$0|" in self.marker(pane).read_text())
        self.assertTrue(self.active(pane))
        self.assertEqual(self.tmux("new", "-d", "-s", "next").returncode, 0)
        self.assertEqual(self.tmux("switch-client", "-t", "next").returncode, 0)
        self.wait_for(lambda: "|$1|" in self.marker(pane).read_text())
        self.tmux("rename-session", "-t", "next", "renamed")
        self.lose(terminal)
        self.assertTrue(self.marker(pane).exists())
        self.wait_for(lambda: not self.active(pane))

        unrelated = self.start(other)
        self.wait_for(lambda: self.marker(other).parent.is_dir())
        self.assertFalse(self.marker(other).exists())
        self.assertFalse(self.active(other))
        self.assertFalse(self.tmux("list-clients").stdout.strip())
        self.lose(unrelated)

        resumed = self.start(pane)
        self.wait_for(lambda: self.tmux("list-clients", "-F", "#{session_name}").stdout.strip() == "renamed")
        self.wait_for(lambda: self.active(pane))
        os.write(resumed[1], b"\x02d")
        self.wait_for(lambda: not self.marker(pane).exists())

        self.assertFalse(self.active(pane))
        self.assertEqual(self.tmux("has-session", "-t", "renamed").returncode, 0)
        os.write(resumed[1], ("tmux -S " + shlex.quote(self.sock) + " attach -t renamed\n").encode())
        self.wait_for(lambda: self.marker(pane).exists())
        self.assertTrue(self.active(pane))
        self.tmux("kill-session", "-t", "renamed")
        self.wait_for(lambda: not self.marker(pane).exists())

    def test_scroll_without_mouse_is_scoped_to_current_attached_pane(self):
        pane = "mobile-scroll"
        terminal = self.start(pane)
        self.wait_for(lambda: self.marker(pane).parent.is_dir())
        os.write(terminal[1], ("tmux -S " + shlex.quote(self.sock) + " new-session -s scroll\n").encode())
        self.wait_for(lambda: self.marker(pane).exists())
        self.tmux("set-option", "-g", "mouse", "off")
        os.write(terminal[1], b"seq 1 300\n")
        self.wait_for(lambda: int(self.tmux("display-message", "-p", "#{history_size}").stdout.strip() or 0) > 100)
        def scroll(lines):
            script = (SOURCE / "tmux-status.sh").read_text().replace("PH_NAMESPACE", pane).replace("PH_SCROLL", str(lines))
            return subprocess.run(["sh", "-c", script], env={**os.environ, "HOME": str(self.home)}, capture_output=True, text=True).stdout
        self.assertEqual(scroll(-12), "active\n")
        self.assertEqual(self.tmux("display-message", "-p", "#{pane_mode}").stdout.strip(), "copy-mode")
        self.assertGreater(int(self.tmux("display-message", "-p", "#{scroll_position}").stdout.strip()), 0)
        self.assertEqual(scroll(120), "active\n")
        self.assertEqual(self.tmux("display-message", "-p", "#{pane_mode}").stdout.strip(), "")
        self.assertEqual(self.tmux("show-option", "-gv", "mouse").stdout.strip(), "off")
        self.tmux("detach-client")
        self.wait_for(lambda: not self.active(pane))
        self.assertEqual(scroll(-12), "")



if __name__ == "__main__":
    unittest.main()
