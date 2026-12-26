from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
root = Path(__file__).resolve().parent
with ZipFile(root / 'dashboard_api.zip', 'w', ZIP_DEFLATED) as z:
    entry=ZipInfo('log_fetch.py',date_time=(2026,1,1,0,0,0))
    entry.compress_type=ZIP_DEFLATED;entry.external_attr=0o644 << 16
    z.writestr(entry,(root/'log_fetch.py').read_bytes())
print('Built dashboard_api.zip')
