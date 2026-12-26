#!/usr/bin/env python3
from pathlib import Path

root=Path(__file__).resolve().parent.parent
out=['/* Generated embedded UI. */', '#include <stddef.h>']
for file in ['index.html','app.js','style.css']:
    name='asset_'+file.replace('.','_')
    data=(root/'web'/file).read_bytes()
    out.append(f'static const unsigned char {name}[] = {{')
    out.extend(','.join(str(v) for v in data[i:i+30])+',' for i in range(0,len(data),30))
    out.append('0};')
    out.append(f'static const size_t {name}_len = {len(data)};')
(root/'generated/assets.h').write_text('\n'.join(out)+'\n')
