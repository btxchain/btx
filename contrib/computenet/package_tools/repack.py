#!/usr/bin/env python3
"""Reproduce a verified extracted source archive without altering its contents."""
import argparse
import json
from pathlib import Path
import stat
import sys
import zipfile
sys.dont_write_bytecode = True
from verify_package import verify, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.package.resolve(strict=True)
    output = args.output.resolve()
    if output == root or root in output.parents:
        raise SystemExit('Archive output must be outside the verified package directory')
    if output.exists():
        raise SystemExit('Output already exists; choose a new archive path')
    manifest = verify(root)
    files = {x['path']: x for x in manifest['files']}
    files['MANIFEST.json'] = {'mode': '0644'}
    files['SHA256SUMS'] = {'mode': '0644'}
    top = manifest['archive_directory']
    if not top or '/' in top or '\\' in top or top in {'.', '..'}:
        raise SystemExit('Unsafe archive_directory')
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name, item in sorted(files.items()):
                info = zipfile.ZipInfo(top + '/' + name, date_time=(2026, 12, 17, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | int(item['mode'], 8)) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, (root / name).read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        print(json.dumps({'status': 'PASS', 'archive': str(output), 'files': len(files), 'bytes': output.stat().st_size, 'sha256': digest(output)}))
    except BaseException:
        if output.is_file():
            output.unlink()
        raise


if __name__ == '__main__':
    main()
