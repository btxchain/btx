#!/usr/bin/env python3
"""Option and height checks for the disposable regtest qualification launcher."""
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from unittest.mock import patch

from qualify_regtest import modelnet_options, spend_allowed

assert spend_allowed(101) is True
assert spend_allowed(99) is False
assert spend_allowed(100) is False
assert spend_allowed(None) is False
assert spend_allowed('101') is False
print('Height gate: 5 cases passed')

daemon = Path('/fixture/btxd')
datadir = Path('/fixture/regtest')
for help_text, expected in (
    ('  -port=<port>\n\n', []),
    ('  -port=<port>\n  -modelnetport=<port>\n', []),
    ('  -port=<port>\n  -modelnet\n      Enable ModelNet\n', ['-modelnet=0']),
):
    with patch('qualify_regtest.subprocess.run', return_value=CompletedProcess([], 0, help_text)) as run:
        assert modelnet_options(daemon, datadir) == expected
        run.assert_called_once_with([str(daemon), f'-datadir={datadir}', '-chain=regtest', '-help'],
                                    capture_output=True, text=True, check=True, timeout=10)
with patch('qualify_regtest.subprocess.run', side_effect=TimeoutExpired([], 10)):
    try:
        modelnet_options(daemon, datadir)
    except TimeoutExpired:
        pass
    else:
        raise AssertionError('The option probe must surface a timeout')
print('Option probe: 4 cases passed')
