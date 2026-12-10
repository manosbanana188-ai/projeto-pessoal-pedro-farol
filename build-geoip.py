#!/usr/bin/env python3
"""Converte o CSV IPv4 do DB-IP (IP to Country Lite, CC BY 4.0) em web/data/geoip-v4.bin.

Formato (little-endian):
  'FGEO' | u32 versão=1 | u32 n_codigos | n_codigos x 2 bytes ASCII | u32 n_faixas
  n_faixas x u32 início | n_faixas x u8 índice do código ('--' = sem dado)
Uso: python3 scripts/build-geoip.py dbip-country-ipv4-num.csv web/data/geoip-v4.bin
"""
import csv, struct, sys

src, out = sys.argv[1], sys.argv[2]
rows = []
with open(src) as f:
    for a, b, cc in csv.reader(f):
        rows.append((int(a), int(b), cc.strip().upper() or '--'))
rows.sort()

merged = []  # (inicio, codigo) — cada faixa vai até o próximo início - 1
prev_end = -1
for a, b, cc in rows:
    if a > prev_end + 1:
        merged.append((prev_end + 1, '--'))
    if merged and merged[-1][1] == cc:
        pass
    else:
        merged.append((a, cc))
    prev_end = max(prev_end, b)
if prev_end < 0xFFFFFFFF:
    merged.append((prev_end + 1, '--'))
# remove entradas iniciais vazias duplicadas
clean = []
for st, cc in merged:
    if clean and clean[-1][1] == cc:
        continue
    clean.append((st, cc))

codes = sorted({cc for _, cc in clean})
idx = {c: i for i, c in enumerate(codes)}
with open(out, 'wb') as f:
    f.write(b'FGEO' + struct.pack('<II', 1, len(codes)))
    for c in codes:
        f.write(c.encode('ascii')[:2].ljust(2, b'-'))
    f.write(struct.pack('<I', len(clean)))
    f.write(struct.pack('<%dI' % len(clean), *[s for s, _ in clean]))
    f.write(bytes(idx[c] for _, c in clean))
print(len(rows), 'linhas ->', len(clean), 'faixas,', len(codes), 'códigos')
