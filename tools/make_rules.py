#!/usr/bin/env python3
"""Generate fingerprints of GPL PS5 SDK startup code; never embeds whole payloads.

Capstone is used at build time only. External PC-relative addresses are masked,
and their instruction ends/types are retained for bounds checking by the scanner.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

EDITS = [
    (0x1e1, 0x13600000, 0x14420000),
    (0x1f8, 0xff340000, 0xff320000),
    (0x209, 0x028c9e80, 0x028d9ea0),
    (0x21a, 0x00d9c064, 0x00da4064),
    (0x22b, 0x0314b510, 0x0315b510),
    (0x23b, 0x02098228, 0x020a8878),
]


def function(path):
    data = Path(path).read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    off = struct.unpack_from('<Q', data, 40)[0]
    ent, count = struct.unpack_from('<HH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, off+i*ent) for i in range(count)]
    for sec in sections:
        if sec[1] != 2:
            continue
        strings = sections[sec[6]]
        names = data[strings[4]:strings[4]+strings[5]]
        for at in range(sec[4], sec[4]+sec[5], sec[9]):
            name, _, _, _, va, size = struct.unpack_from('<IBBHQQ', data, at)
            if names[name:names.find(b'\0', name)] == b'__kernel_init':
                for s in sections:
                    if s[1] != 8 and s[3] <= va and va+size <= s[3]+s[5]:
                        start = s[4]+va-s[3]
                        return data[start:start+size], va
    raise ValueError('__kernel_init not found')


def fingerprint(path, name, editable):
    code, va = function(path)
    normalized = bytearray(code)
    refs = []
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    decoded = list(decoder.disasm(code, va))
    assert sum(x.size for x in decoded) == len(code)
    for ins in decoded:
        rel = ins.address-va
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                at, size = rel+ins.disp_offset, ins.disp_size
                assert size == 4
                normalized[at:at+size] = b'\0'*size
                refs.append([at, rel+ins.size, 0])
            elif op.type == X86_OP_IMM and (ins.mnemonic == 'call' or ins.mnemonic.startswith('j')):
                if not va <= op.imm < va+len(code):
                    at, size = rel+ins.imm_offset, ins.imm_size
                    assert size == 4
                    normalized[at:at+size] = b'\0'*size
                    refs.append([at, rel+ins.size, 1])
    refs = sorted(set(map(tuple, refs)))
    after = bytearray(normalized)
    if editable:
        assert len(code) == 3645
        for at, before, value in EDITS:
            assert struct.unpack_from('<I', code, at)[0] == before
            assert all(not (r <= at+3 and at < r+4) for r, _, _ in refs)
            struct.pack_into('<I', after, at, value)
    return {'name': name, 'size': len(code), 'before': normalized.hex(),
            'after': after.hex(), 'refs': refs, 'edits': EDITS if editable else [],
            'sha256': hashlib.sha256(normalized).hexdigest(),
            'target_firmwares': ['14.00','14.10','14.20','14.22','14.23','14.40','14.42']}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--legacy', required=True)
    p.add_argument('--verify-legacy', required=True)
    p.add_argument('--modern', required=True)
    p.add_argument('--out', default='generated')
    a = p.parse_args()
    legacy = fingerprint(a.legacy, 'SDK legacy 13.60 profile', True)
    other = fingerprint(a.verify_legacy, legacy['name'], True)
    assert legacy == other, 'The two independently linked SDK functions differ'
    rules = [legacy, fingerprint(a.modern, 'SDK dfcd88c with native supported 14.xx profiles', False)]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out/'rules.json').write_text(json.dumps(rules, indent=2)+'\n')
    h = ['/* Generated GPL-3.0-or-later PS5 SDK fingerprints. See RULES.md. */']
    for i, rule in enumerate(rules):
        for key in ['before', 'after']:
            b = bytes.fromhex(rule[key])
            h.append(f'static const unsigned char rule_{i}_{key}[] = {{')
            h += [','.join(f'0x{x:02x}' for x in b[j:j+20])+',' for j in range(0,len(b),20)]
            h.append('};')
        h.append(f'static const Ref rule_{i}_refs[] = {{')
        h += [f'{{{at},{end},{kind}}},' for at,end,kind in rule['refs']]
        h.append('};')
    h.append('static const Rule rules[] = {')
    for i,r in enumerate(rules):
        h.append('{'+f'"{r["name"]}",{r["size"]},rule_{i}_before,rule_{i}_after,rule_{i}_refs,'
                 f'{len(r["refs"])},{len(r["edits"])}'+'},')
    h += ['};', '#define RULE_COUNT (sizeof(rules)/sizeof(rules[0]))']
    (out/'rules.h').write_text('\n'.join(h)+'\n')
    print('Generated', [(r['name'],r['size'],len(r['refs'])) for r in rules])


if __name__ == '__main__':
    main()
