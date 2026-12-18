"""Commit an editor save on the SSH host without exposing a partial file."""
import fcntl
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile


def save(path, revision, contents):
    path = os.path.realpath(path)
    # Opening for write also enforces the target file's access permissions.
    descriptor = os.open(path, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'r+b', buffering=0) as original:
        fcntl.flock(original, fcntl.LOCK_EX)
        before = os.fstat(original.fileno())
        if before.st_nlink == 0:
            raise ValueError('File changed on the host. Reopen it before saving.')
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError('Only regular files with a single hard link can be saved')
        if before.st_mode & (stat.S_ISUID | stat.S_ISGID):
            raise ValueError('Privileged executables cannot be edited here')
        if before.st_size > 2 * 1024**2 or hashlib.sha256(original.read(2 * 1024**2 + 1)).hexdigest() != revision:
            raise ValueError('File changed on the host. Reopen it before saving.')
        fd, temp = tempfile.mkstemp(prefix='.porthub-edit-', dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(contents)
                output.flush()
                os.fchown(output.fileno(), before.st_uid, before.st_gid)
                shutil.copystat(path, temp)
                os.utime(temp, None)
                os.fsync(output.fileno())
            current = os.stat(path)
            if not os.path.samestat(current, before) or current.st_ctime_ns != before.st_ctime_ns:
                raise ValueError('File changed on the host. Reopen it before saving.')
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
    return {'revision': hashlib.sha256(contents).hexdigest()}


try:
    expected_size = int(sys.argv[3])
    contents = sys.stdin.buffer.read(expected_size + 1)
    if len(contents) != expected_size:
        raise ValueError('File transfer interrupted. Retry the save.')
    print(json.dumps(save(sys.argv[1], sys.argv[2], contents)))
except (ValueError, OSError) as error:
    print(json.dumps({'error': str(error)}))
