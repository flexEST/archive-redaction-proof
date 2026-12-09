#!/usr/bin/env python3
"""Check a staged export against an explicit checksum and removal manifest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from collections import defaultdict


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def load_manifest(path):
    doc = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object)
    if not isinstance(doc, dict) or set(doc) != {'allow', 'remove'}:
        raise ValueError('manifest must contain exactly allow and remove objects')
    for name in ('allow', 'remove'):
        rules = doc[name]
        if not isinstance(rules, dict):
            raise ValueError(f'{name} must be an object')
        for rel, digest in rules.items():
            if (any(ch in rel for ch in '\\:') or any(ord(ch) < 32 for ch in rel)
                    or any(part in ('', '.', '..') for part in rel.split('/'))):
                raise ValueError(f'invalid manifest path: {rel!r}')
            if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
                raise ValueError(f'invalid SHA-256 for {rel!r}')
    overlap = set(doc['allow']) & set(doc['remove'])
    if overlap:
        raise ValueError(f'overlapping allow/remove paths: {sorted(overlap)!r}')
    for rel in doc['allow']:
        parts = rel.split('/')
        if any('/'.join(parts[:i]) in doc['allow'] for i in range(1, len(parts))):
            raise ValueError(f'allow paths conflict: {rel!r}')
    return doc


def digest_file(path, expected):
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
    flags |= getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        initial = os.fstat(stream.fileno())
        if not stat.S_ISREG(initial.st_mode) or not os.path.samestat(expected, initial):
            raise ValueError(f'file was replaced during capture: {str(path)!r}')
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(128 * 1024), b''):
            h.update(block)
        end = os.fstat(stream.fileno())
        if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
                end.st_size, end.st_mtime_ns, end.st_ctime_ns):
            raise ValueError(f'file changed during capture: {str(path)!r}')
        return h.hexdigest()


def inventory(root):
    root_stat = root.lstat()
    if not stat.S_ISDIR(root_stat.st_mode) or getattr(root_stat, 'st_reparse_tag', 0):
        raise ValueError('export root must be a real directory, not a link')
    todo = [root]
    while todo:
        with os.scandir(todo.pop()) as entries:
            for entry in entries:
                path = Path(entry.path)
                rel = path.relative_to(root).as_posix()
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode) or getattr(st, 'st_reparse_tag', 0):
                    yield rel, 'link', None
                elif stat.S_ISDIR(st.st_mode):
                    yield rel, 'directory', None
                    todo.append(path)
                elif stat.S_ISREG(st.st_mode):
                    yield rel, 'file', digest_file(path, st)
                else:
                    yield rel, 'special', None


def audit(root, manifest):
    allowed, removed = manifest['allow'], manifest['remove']
    original_by_hash = defaultdict(list)
    for rel, sha in removed.items():
        original_by_hash[sha].append(rel)
    issues = []
    seen_files = set()

    def add(code, path, **detail):
        issues.append(dict(code=code, path=path, **detail))

    for rel, kind, sha in inventory(root):
        if rel in removed:
            add('removed_path_present', rel)
        if kind == 'directory':
            continue
        if kind != 'file':
            add('unsupported_' + kind, rel)
            continue
        seen_files.add(rel)
        if rel not in allowed:
            if rel not in removed:
                add('unexpected_file', rel)
        elif sha != allowed[rel]:
            add('checksum_mismatch', rel, expected=allowed[rel], actual=sha)
        if sha in original_by_hash:
            add('removed_content_present', rel, originals=sorted(original_by_hash[sha]))
    for rel in set(allowed) - seen_files:
        add('missing_allowed_file', rel)
    return dict(
        passed=not issues, checked_files=len(seen_files), expected_files=len(allowed),
        issues=sorted(issues, key=lambda row: (row['path'], row['code'])),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('export', type=Path)
    args = parser.parse_args()
    try:
        report = audit(args.export, load_manifest(args.manifest))
    except (OSError, ValueError) as exc:
        # JSON on stderr keeps terminal control characters from path names inert.
        print(json.dumps({'error': str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
