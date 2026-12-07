import asyncio, os
os.chdir(os.path.dirname(os.path.abspath(__file__)))
import nbformat
from nbclient import NotebookClient

nb = nbformat.read('botsv1_analysis.ipynb', as_version=4)
client = NotebookClient(nb, timeout=300, kernel_name='python3')
asyncio.run(client.async_execute())
nbformat.write(nb, 'botsv1_analysis.ipynb')

errs = 0
vercell = None
for c in nb.cells:
    for o in c.get('outputs', []):
        if o.get('output_type') == 'error':
            errs += 1
    if 'pip install pandas' in ''.join(c['source']):
        vercell = '\n'.join(''.join(o.get('text', '')) for o in c.get('outputs', []))
print('errors:', errs)
print('versions output:')
print(vercell)
