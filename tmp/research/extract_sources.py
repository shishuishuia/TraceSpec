from pathlib import Path
import re
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[2]
for path in sorted((ROOT / 'research' / 'papers').glob('*.pdf')):
    doc = PdfReader(path)
    text = '\n\n'.join(f'===== PAGE {i+1} =====\n' + page.extract_text() for i, page in enumerate(doc.pages))
    (ROOT / 'tmp' / 'research' / f'{path.stem}.txt').write_text(text, encoding='utf-8')
    print(path.name, len(doc.pages), 'pages', len(text), 'characters')

site = (ROOT / 'tmp' / 'research' / 'datacon_site.js').read_text(encoding='utf-8')
for match in re.finditer(r'.{0,120}(?:introduction|web\.competition\.get|/api01/competition/[^"\s]*|competitionId,"/detail|subjectPage__datacon-2025|subjectPage__datacon-2026).{0,220}', site):
    print(match.group())
