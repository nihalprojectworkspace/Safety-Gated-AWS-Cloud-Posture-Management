from pathlib import Path
import json
import re

root = Path(__file__).resolve().parent
source = (root / 'worker.template.js').read_text(encoding='utf-8')
login = (root / 'login.html').read_text(encoding='utf-8')
# Replace only the login HTML constant. Preserve existing authentication/API edits.
pattern = r'const LOGIN\s*=.*?;\s*(?=const enc\s*=)'
source, count = re.subn(pattern, lambda match: 'const LOGIN = ' + json.dumps(login) + ';\n', source, count=1, flags=re.DOTALL)
if count != 1:
    raise SystemExit('Login constant not found. No Worker was generated; retain your template and check its LOGIN/enc declarations.')
source = source.replace('__HTML__', json.dumps((root / 'index.html').read_text(encoding='utf-8')))
source = source.replace('__APP__', json.dumps((root / 'app.js').read_text(encoding='utf-8')))
# Retain the two compatibility fixes discussed during deployment.
source = source.replace("'Referrer-Policy':'no-referrer'", "'Referrer-Policy':'same-origin'")
# Keep your existing fetch/logging edits. Add a redirect guard only if converting
# a legacy unsupported redirect mode.
legacy = bool(re.search(r"redirect\s*:\s*['\"]error['\"]", source))
if legacy:
    source = re.sub(r"redirect\s*:\s*['\"]error['\"]", "redirect: 'manual'", source)
    source, guarded = re.subn(r'(const upstream\s*=\s*await fetch\(.*?\);)', lambda m: m[1] + '\n    if (upstream.status >= 300 && upstream.status < 400) throw new Error(\"Unexpected AWS API redirect\");', source, count=1, flags=re.DOTALL)
    if guarded != 1:
        raise SystemExit("Cannot add upstream redirect guard; no Worker generated.")
(root / 'worker.js').write_text(source, encoding='utf-8')
print('Built worker.js using your existing template and updated UI.')
