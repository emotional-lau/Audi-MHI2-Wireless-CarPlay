"""Reproduce the core offline P0916 checks against a local application export."""

import argparse
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app_image', type=Path, help='application export containing eso/bin/apps')
    parser.add_argument('--scan-provider', action='store_true', help='also scan the exported ARM ELF files')
    options = parser.parse_args()
    image = options.app_image.resolve()
    bluetooth = image / 'eso/bin/apps/bluetooth'
    btstack = image / 'eso/bin/apps/btstack'
    airplay = image / 'eso/lib/libairplay.so'
    for path in (bluetooth, btstack):
        if not path.is_file():
            parser.error(f'missing input {path}')

    checks = [
        ('p0916_verify_owner.py', btstack),
        ('p0916_verify_service_policy.py', bluetooth, btstack),
        ('p0916_dispatch_fixture.py', btstack),
        ('p0916_service_inventory.py', btstack, '--verify'),
        ('p0916_rfcomm_probe_audit.py', btstack),
    ]
    if airplay.is_file():
        checks.append(('p0916_airplay210_audit.py', airplay))
        checks.append(('p0916_dio_si_audit.py', image))
    cm = image / 'eso/bin/apps/connectionmanager'
    if cm.is_file():
        checks.append(('build_cm_nosim_candidate.py', cm))
    if options.scan_provider:
        checks.append(('p0916_iap_factory_scan.py', image))

    tools = Path(__file__).resolve().parent
    for script, *arguments in checks:
        print(f'\n== {script} ==', flush=True)
        subprocess.run([sys.executable, '-B', str(tools / script), *map(str, arguments)], check=True)
    print('\nP0916 offline checks passed.')


if __name__ == '__main__':
    main()
