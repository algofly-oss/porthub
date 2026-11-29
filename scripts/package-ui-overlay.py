#!/usr/bin/env python3
"""Package a Next export with matching gzip siblings for an existing UI image.

Overlay deployments must replace compressed variants too: ServeDir prefers an
existing .gz file for browser requests even when the plain file is newer.
"""
import argparse
import gzip
import io
from pathlib import Path
import tarfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('export', type=Path)
parser.add_argument('archive', type=Path)
args = parser.parse_args()
root = args.export.resolve()
assert (root / 'home.html').is_file(), 'Expected a complete Next export'
assert not args.archive.resolve().is_relative_to(root), 'Archive must be outside export'
with tarfile.open(args.archive, 'w') as archive:
    for path in sorted(root.rglob('*')):
        if not path.is_file() or path.suffix in {'.gz', '.br'}:
            continue
        name = path.relative_to(root).as_posix()
        archive.add(path, arcname=name, recursive=False)
        if path.suffix in {'.html', '.js', '.css', '.json', '.svg'}:
            compressed = gzip.compress(path.read_bytes(), compresslevel=9, mtime=0)
            info = tarfile.TarInfo(name + '.gz')
            info.size = len(compressed)
            info.mode = 0o644
            info.mtime = int(path.stat().st_mtime)
            archive.addfile(info, io.BytesIO(compressed))
print(args.archive)
