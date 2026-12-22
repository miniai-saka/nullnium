"""Parse implementation sources without compiling Chromium on the client."""
from pathlib import Path
import json
import re
import tree_sitter
import tree_sitter_c_sharp
import tree_sitter_cpp
import tree_sitter_typescript
import tree_sitter_rust
import yaml

languages = {'.cs': tree_sitter_c_sharp.language(), '.cc': tree_sitter_cpp.language(),
             '.h': tree_sitter_cpp.language(), '.ts': tree_sitter_typescript.language_typescript(),
             '.rs': tree_sitter_rust.language()}
errors = []
count = 0
for folder in ['vpn', 'chromium', 'hashes', 'tools', '.github']:
    for path in Path(folder).rglob('*'):
        if not path.is_file() or any(part in {'target', 'obj', 'bin', '__pycache__'} for part in path.parts):
            continue
        if path.suffix in languages:
            tree = tree_sitter.Parser(tree_sitter.Language(languages[path.suffix])).parse(path.read_bytes())
            if tree.root_node.has_error:
                errors.append(str(path))
            count += 1
        elif path.suffix in {'.yml', '.yaml'}:
            yaml.safe_load(path.read_text(encoding='utf-8'))
            count += 1
        elif path.suffix == '.py':
            compile(path.read_text(encoding='utf-8'), str(path), 'exec')
            count += 1
lock = json.loads(Path('chromium.lock.json').read_text(encoding='utf-8'))
if not re.fullmatch('[0-9a-f]{40}', lock['revision']):
    errors.append('chromium.lock.json revision')
print(f'Parsed {count} implementation/configuration files')
if errors:
    raise SystemExit('Syntax errors: '+', '.join(errors))
