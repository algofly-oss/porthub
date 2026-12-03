"""Inspect this connection's foreground process without typing into its PTY."""
import glob
import json
import os
import shutil
import stat
import subprocess
import sys


def process(pid):
    raw = open('/proc/%s/stat' % pid).read()
    fields = raw[raw.rfind(')') + 2:].split()
    return {'pid': int(pid), 'group': int(fields[2]), 'tty': int(fields[4]),
            'foreground': int(fields[5]), 'start': fields[19]}


def program(pid):
    try:
        executable = os.path.basename(os.readlink('/proc/%s/exe' % pid)).replace(' (deleted)', '')
        args = open('/proc/%s/cmdline' % pid, 'rb').read().split(b'\0')
        args = [value.decode('utf-8', 'replace') for value in args[:3]]
        if executable in ('codex', 'claude', 'opencode'):
            return executable
        if executable in ('node', 'bun', 'nodejs'):
            for arg in args[1:]:
                if '/@openai/codex/' in arg: return 'codex'
                if '/@anthropic-ai/claude-code/' in arg: return 'claude'
                if os.path.basename(arg) in ('opencode', 'opencode.js'): return 'opencode'
        return executable
    except (OSError, ValueError):
        return ''


def foreground(root):
    parent = process(root)
    members = []
    for path in glob.glob('/proc/[0-9]*/stat'):
        try:
            item = process(path.split('/')[2])
            if item['tty'] == parent['tty'] and item['group'] == parent['foreground']:
                members.append(item)
        except (OSError, ValueError, IndexError):
            pass
    if not members: raise ValueError('No foreground process')
    def priority(item):
        app = program(item['pid'])
        rank = 0 if app == 'tmux' else 1 if app in ('codex', 'claude', 'opencode') else 2 if app in ('ssh', 'mosh', 'mosh-client', 'docker', 'podman', 'kubectl', 'screen') else 3
        return rank, item['pid'] != item['group'], item['pid']
    return sorted(members, key=priority)[0]


def inspect(directory, namespace):
    attrs = os.lstat(directory)
    if not stat.S_ISDIR(attrs.st_mode) or attrs.st_uid != os.getuid() or attrs.st_mode & 0o077:
        raise ValueError('Invalid connection record')
    identity = open(directory + '/identity').read()
    root = int(identity.split(' ', 1)[0])
    initial = identity[identity.rfind(')') + 2:].split()[19]
    if process(root)['start'] != initial: raise ValueError('Connection process changed')
    tty = os.readlink('/proc/%s/fd/0' % root)
    if not tty.startswith('/dev/'): raise ValueError('No terminal')
    current = foreground(root)
    for _ in range(4):
        if program(current['pid']) != 'tmux': break
        binary = shutil.which('tmux')
        if not binary: raise ValueError('tmux unavailable')
        sockets = glob.glob('/tmp/tmux-%s/*' % os.getuid())
        if namespace:
            directory = os.path.expanduser('~/.porthub-tmux/' + namespace)
            try:
                run = open(directory + '/current').read().strip()
                if '/' not in run and run.startswith('run.'):
                    sockets.insert(0, open(directory + '/' + run + '/state').read().strip().split('|', 5)[5])
            except (OSError, IndexError): pass
        pane = None
        for socket in dict.fromkeys(sockets[:32]):
            try:
                output = subprocess.check_output([binary, '-S', socket, 'list-clients', '-F',
                    '#{client_tty}\t#{pane_pid}\t#{pane_tty}'], stderr=subprocess.DEVNULL, timeout=1).decode()
                for line in output.splitlines():
                    fields = line.split('\t')
                    if len(fields) == 3 and fields[0] == tty and fields[1].isdigit():
                        pane = int(fields[1]); tty = fields[2]; break
                if pane: break
            except (OSError, subprocess.SubprocessError): pass
        if not pane: raise ValueError('Cannot identify the active tmux pane')
        current = foreground(pane)
    app = program(current['pid'])
    if app in ('ssh', 'mosh', 'mosh-client', 'docker', 'podman', 'kubectl', 'screen', 'tmux'):
        raise ValueError('Nested terminal destination needs an explicit folder')
    cwd = os.readlink('/proc/%s/cwd' % current['pid'])
    if not cwd.startswith('/') or cwd.endswith(' (deleted)'): raise ValueError('Directory unavailable')
    if process(current['pid'])['start'] != current['start']: raise ValueError('Foreground process changed')
    return {'directory': cwd, 'application': app if app in ('codex', 'claude', 'opencode') else None,
            'identity': '%s:%s:%s' % (current['pid'], current['start'], tty)}


if __name__ == '__main__':
    try:
        print(json.dumps(inspect(sys.argv[1], sys.argv[2])))
    except Exception:
        print('{}')
