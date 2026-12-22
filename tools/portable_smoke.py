import json
import os
from pathlib import Path
import subprocess
import sys

suffix = '.exe' if os.name == 'nt' else ''
subprocess.run([sys.executable, 'tools/pack.py', 'build/fixture', 'build/fixture.7z'], check=True)
output = Path('build/smoke/nullnium'+suffix).resolve()
subprocess.run([sys.executable, 'tools/make_portable.py', 'build/portable/launcher'+suffix, 'build/fixture.7z', str(output)], check=True)
result = output.parent/'result.json'
environment = dict(os.environ, NULLNIUM_PORTABLE_SMOKE_OUTPUT=str(result))
subprocess.run([str(output), '--portable-smoke'], env=environment, timeout=60, check=True)
arguments = json.loads(result.read_text(encoding='utf-8'))
assert '--portable-smoke' in arguments
assert '--user-data-dir='+str(output.parent/'UserData') in arguments
assert (output.parent/'UserData').is_dir()
print('Single-file extraction, argument forwarding and portable profile passed')
