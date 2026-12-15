#!/usr/bin/env python3
"""Exercise an independently built exact module; this is not CMVP deployment qualification.
Run under a trusted root-owned fixture directory (a Linux user namespace is sufficient
for an isolated CI filesystem test). Never point the fixture at a production installation.
"""
import argparse
import hashlib
import json
import pathlib
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True, type=pathlib.Path)
    parser.add_argument('--fixture', required=True, type=pathlib.Path)
    args = parser.parse_args()
    original_module = (args.fixture/'fips.so').read_bytes()
    original_config = (args.fixture/'fipsmodule.cnf').read_bytes()
    digest = lambda x: hashlib.sha256(x).hexdigest()
    results = []
    with tempfile.TemporaryDirectory(prefix='negative-', dir=args.fixture) as temp:
        base = pathlib.Path(temp)
        def case(name, module=original_module, config=original_config, old_module_hash=False,
                 old_config_hash=False, failure=None, extra=()):
            folder = base/name
            folder.mkdir(mode=0o700)
            mf, cf = folder/'fips.so', folder/'fipsmodule.cnf'
            mf.write_bytes(module)
            cf.write_bytes(config)
            command = [str(args.binary.resolve()), str(mf), str(cf),
                       digest(original_module if old_module_hash else module),
                       digest(original_config if old_config_hash else config), *extra]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            output = result.stdout + result.stderr
            passed = result.returncode == 0 if failure is None else result.returncode != 0 and failure in output
            results.append({'case': name, 'pass': passed, 'detail': output.strip()})
            if not passed:
                raise RuntimeError(f'{name}: expected {failure!r}, got {output!r}')
        case('valid')
        changed = original_module[:-1] + bytes([original_module[-1]^1])
        case('module-digest-mismatch', module=changed, old_module_hash=True, failure='digest mismatch')
        case('module-integrity-selftest', module=changed, failure='required FIPS provider unavailable')
        case('config-digest-mismatch', config=original_config+b'\n# mutation\n', old_config_hash=True, failure='digest mismatch')
        case('disabled-check', config=original_config.replace(b'security-checks = 1',b'security-checks = 0'), failure='cannot be disabled')
        case('include-injection', config=original_config+b'\n.include /etc/ssl/openssl.cnf\n', failure='flattened')
        case('environment-expansion', config=original_config+b'\nunknown = $ENV::HOME\n', failure='variables')
        case('second-provider-section', config=original_config+b'\n[default_sect]\nactivate = 1\n', failure='flattened')
        case('duplicate-field', config=original_config+b'\nsecurity-checks = 1\n', failure='duplicate')
        case('actual-selftest-failure', extra=('--corrupt-selftest',))
    print(json.dumps({'deployment_qualification': False, 'cases': results}, indent=2))

if __name__ == '__main__':
    main()
