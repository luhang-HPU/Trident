#!/usr/bin/env python3
"""Compare paired Q20 D31 plaintext and decrypted logits, independently of target labels."""
import argparse
import csv
import json
import math
from pathlib import Path
import re

from validate_results import validate_keyswitch_contract


def field(text, name):
    found = re.findall(r'^' + re.escape(name) + r': *(.+)$', text, re.M)
    if len(found) != 1:
        raise ValueError(f'expected exactly one {name!r} field')
    return found[0]


def ranking(values):
    if len(values) != 10 or not all(map(math.isfinite, values)):
        raise ValueError('expected 10 finite logits')
    best, second = sorted(range(10), key=values.__getitem__, reverse=True)[:2]
    return best, values[best] - values[second]


def read_pair(path, image, reference=None, scale_bits=32):
    text = path.read_text()
    if int(field(text, 'image_id')) != image:
        raise ValueError('image ID mismatch')
    if 'route=functional_relu logN=15 log_slots=14' not in text or 'timing_mode=validation' not in text:
        raise ValueError('missing paired ResNet20 validation')
    config = field(text, 'functional_config')
    if not all(token in config.split() for token in
               ('degree=31', 'carrier_degree=23', 'bound=1', 'dft_depth=2', 'cts_depth=3')):
        raise ValueError('unexpected activation or DFT configuration')
    q, p = (list(map(int, field(text, key).split())) for key in ('Q_primes', 'P_primes'))
    expected_q, expected_p = {
        32: ([32, 25, 24, 24] + [32]*16, [40]*5),
        36: ([36, 25, 25, 25] + [36]*16, [38]*5),
    }[scale_bits]
    if [x.bit_length() for x in q] != expected_q or [x.bit_length() for x in p] != expected_p:
        raise ValueError('unexpected Q/P bit sizes')
    ckks = field(text, 'ckks_config').split(', ')
    if f'log_scale={scale_bits}' not in ckks or f'bootstrap_scaling_log={scale_bits}' not in ckks:
        raise ValueError('wrong scale')
    validate_keyswitch_contract(text, 'adaptive_dnum_dynamic_p', q_count=20)
    stages = re.findall(r'^functional_stage site=(\d+) part=(\w+) level=(\d+)', text, re.M)
    schedule = [('stc', 0), ('encapsulate', 0), ('modraise', 19), ('decapsulate', 19),
                ('cts', 16), ('carrier', 11), ('periodic', 8), ('output', 3)]
    if stages != [(str(i), name, str(level)) for i in range(19) for name, level in schedule]:
        raise ValueError('unexpected bootstrap stages or levels')
    if field(text, 'functional_summary') != 'calls=19':
        raise ValueError('incomplete inference')
    plain, cipher = (list(map(float, field(text, name).split())) for name in ('plain logits', 'final_logits'))
    a, am = ranking(plain)
    b, bm = ranking(cipher)
    if (a, b, int(a == b)) != tuple(int(field(text, name)) for name in
                                   ('plain predicted label', 'predicted label', 'top1_match')):
        raise ValueError('logged predictions disagree with logits')
    row = dict(image_id=image, plain_top1=a, decrypted_top1=b, match=a == b, plain_margin=am,
               decrypted_margin=bm, max_abs_error=max(abs(x-y) for x, y in zip(plain, cipher)))
    if reference is not None:
        other = reference['logits'][image]
        error = max(abs(x-y) for x, y in zip(plain, other))
        if ranking(other)[0] != a or error > 1e-8:
            raise ValueError('independent FP64 and C++ plaintext references differ')
        row['fp64_check_error'] = error
    return dict(**row, plain_logits=plain, decrypted_logits=cipher, trace=path.name), (q, p)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('logs', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--count', type=int, default=30)
    parser.add_argument('--scale-bits', type=int, choices=(32, 36), default=32)
    parser.add_argument('--reference', type=Path, help='optional independent FP64 reference JSON')
    args = parser.parse_args()
    if args.count < 1:
        parser.error('count must be positive')
    reference = json.loads(args.reference.read_text()) if args.reference else None
    pairs = []
    moduli = None
    for i in range(args.count):
        files = list(args.logs.glob(f'resnet20_cifar10_image{i}_*_dnum4_q20_{args.scale_bits}bit_*.txt'))
        if len(files) != 1:
            raise ValueError(f'image {i} has {len(files)} traces, expected one')
        try:
            row, primes = read_pair(files[0], i, reference, args.scale_bits)
        except ValueError as exc:
            raise ValueError(f'{files[0]}: {exc}') from exc
        if moduli is not None and moduli != primes:
            raise ValueError(f'image {i} has different primes')
        moduli = primes
        pairs.append(row)
    mismatches = [r['image_id'] for r in pairs if not r['match']]
    matches = len(pairs) - len(mismatches)
    report = dict(images=len(pairs), matches=matches, agreement=matches/len(pairs),
                  mismatches=mismatches, max_abs_error=max(r['max_abs_error'] for r in pairs))
    if reference:
        report['max_fp64_check_error'] = max(r['fp64_check_error'] for r in pairs)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output/'summary.json').write_text(json.dumps(dict(**report, q=moduli[0], p=moduli[1],
                                                          pairs=pairs), indent=2)+'\n')
    with (args.output/'predictions.csv').open('w', newline='') as stream:
        keys = [k for k in pairs[0] if k not in ('plain_logits', 'decrypted_logits')]
        cols = [f'{side}_{i}' for side in ('plain', 'decrypted') for i in range(10)]
        writer = csv.writer(stream)
        writer.writerow(keys + cols)
        for r in pairs:
            writer.writerow([r[k] for k in keys] + r['plain_logits'] + r['decrypted_logits'])
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
