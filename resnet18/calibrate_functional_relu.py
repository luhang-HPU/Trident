#!/usr/bin/env python3
"""Offline D31 fitting with fixed ResNet18 weights; no gradient/model training.

Requires numpy and CPU PyTorch only for offline calibration. Production C++
loads the frozen profile/coefficient files without these Python dependencies.
"""
import argparse
import hashlib
import json
from pathlib import Path
import time

import numpy as np
import torch
import d31_plain_reference as ref


def basis(x):
    angle = 2 * np.pi * ref.phase * np.asarray(x)[:, None] * np.arange(1, 32)
    return np.column_stack((np.ones(len(x)), np.cos(angle), np.sin(angle)))


def fit_coefficients(samples, bound, uniform_weight, constraint):
    x = samples / bound
    actual = basis(x)
    grid = np.linspace(-1, 1, 2049)
    matrix = np.vstack((actual / np.sqrt(len(x)),
                        basis(grid) * np.sqrt(uniform_weight / len(grid))))
    target = np.r_[np.maximum(x, 0) / np.sqrt(len(x)),
                   np.maximum(grid, 0) * np.sqrt(uniform_weight / len(grid))]
    if constraint == 'none':
        coefficients = np.linalg.lstsq(matrix, target, rcond=None)[0]
    else:
        groups = [np.ones(len(x), dtype=bool)] if constraint == 'mean' else [x < 0, x >= 0]
        groups = [g for g in groups if g.any()]
        constraints = np.array([actual[g].mean(axis=0) for g in groups])
        values = np.array([np.maximum(x[g], 0).mean() for g in groups])
        # Enforce linear mean-error equalities without optimizing any network weights.
        _, singular, vt = np.linalg.svd(constraints, full_matrices=True)
        rank = int(np.count_nonzero(singular > singular[0] * 1e-12))
        nullspace = vt[rank:].T
        particular = np.linalg.lstsq(constraints, values, rcond=None)[0]
        correction = np.linalg.lstsq(matrix @ nullspace, target - matrix @ particular, rcond=None)[0]
        coefficients = particular + nullspace @ correction
    pairs = np.column_stack((coefficients[1:32], coefficients[32:]))
    dense = np.linspace(-1, 1, 200001)
    dense_error = basis(dense) @ coefficients - np.maximum(dense, 0)
    error = actual @ coefficients - np.maximum(x, 0)
    metadata = dict(sampled_max_error=float(abs(dense_error).max()), grid_points=len(dense),
                    coefficient_l1=float(abs(coefficients).sum()),
                    sample_mean_error=float(error.mean()), sample_rmse=float(np.sqrt(np.mean(error**2))))
    return (ref.phase, float(coefficients[0]), pairs), metadata


def evaluate(ids, exact, bounds, fits=None):
    rows = []
    for image in ids:
        logits, violations = ref.forward(image, bounds, fits=fits)
        error = logits - exact[image]
        rows.append(dict(image_id=image, prediction=int(logits.argmax()),
                         exact_prediction=int(exact[image].argmax()),
                         matches_exact=int(logits.argmax()) == int(exact[image].argmax()),
                         valid=not violations, violations=violations,
                         logit_rmse=float(np.sqrt(np.mean(error**2))),
                         max_logit_error=float(abs(error).max()), logits=logits.tolist()))
    return dict(rows=rows, matches=sum(r['matches_exact'] and r['valid'] for r in rows),
                valid=sum(r['valid'] for r in rows), total=len(rows),
                mean_logit_rmse=float(np.mean([r['logit_rmse'] for r in rows])))


def write_profile(folder, bounds, fits, metadata):
    folder.mkdir(parents=True, exist_ok=True)
    lines = ['RESNET18_D31_PROFILE_V1']
    for site, (name, bound, fit) in enumerate(zip(ref.SITES, bounds, fits)):
        phase, constant, pairs = fit
        # Header describes this frozen fit's measured normalized error, not a certificate.
        measured = metadata['site_stats'][site]['sampled_max_error']
        text = f'RELU_TRIG_V1\n{phase:.17g} 31 {measured:.17g}\n{constant:.17g}\n'
        text += ''.join(f'{a:.17g} {b:.17g}\n' for a, b in pairs)
        filename = f'site-{site:02d}.txt'
        (folder / filename).write_text(text)
        lines.append(f'{name} {bound:.17g} "{filename}"')
    (folder / 'profile.txt').write_text('\n'.join(lines) + '\n')
    (folder / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')


def add_sensitive_candidates(candidates, calibration, exact, bounds, original_fits, original_stats, manifest, output):
    """Reuse fitted functions; constrain only the three previously diagnosed sites."""
    sensitive = ['layer2.block1.relu1', 'layer3.block1.relu1', 'layer4.block0.relu1']
    positions = {ref.SITES.index(name) for name in sensitive}
    registry = {c['name']: c for c in candidates}
    for weight in [0.001, 0.01, 0.1]:
        constrained = registry.get(f'split_mean_w{weight}')
        ordinary = registry.get(f'none_w{weight}')
        if not constrained or not ordinary: continue
        for base in ['original', 'distribution']:
            base_fits = original_fits if base == 'original' else ordinary['fits']
            base_stats = original_stats if base == 'original' else ordinary['site_stats']
            fits = [constrained['fits'][i] if i in positions else base_fits[i] for i in range(17)]
            stats = [constrained['site_stats'][i] if i in positions else base_stats[i] for i in range(17)]
            result = evaluate(calibration, exact, bounds, fits)
            record = dict(name=f'sensitive_{base}_w{weight}', fits=fits, site_stats=stats,
                          bias_constraint='split_mean_sensitive', bias_sites=sensitive,
                          uniform_weight=weight, other_sites=base, calibration=result, guard_pass=True)
            write_profile(output / record['name'], bounds, fits,
                          dict(manifest, **{k: v for k, v in record.items() if k != 'fits'}))
            if result['valid'] == len(calibration): candidates.append(record)
            print(record['name'], result['matches'], '/', result['total'],
                  'RMSE', result['mean_logit_rmse'], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--calibration', type=int, nargs=2, default=[10, 19], metavar=('START', 'END'))
    parser.add_argument('--validate-range', type=int, nargs=2, action='append', default=[], metavar=('START', 'END'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--margin', type=float, default=1.25)
    args = parser.parse_args()
    if args.calibration[0] > args.calibration[1] or any(a > b for a, b in args.validate_range):
        parser.error('range START must be <= END')
    calibration = list(range(args.calibration[0], args.calibration[1] + 1))
    validation = [i for a, b in args.validate_range for i in range(a, b + 1)]
    if not calibration or len(validation) != len(set(validation)) or set(calibration) & set(validation):
        parser.error('calibration/validation must be nonempty ordered ranges and disjoint, without repeated validation IDs')
    if min(calibration + validation) < 0 or max(calibration + validation) >= len(ref.images):
        parser.error(f'image ID outside the available {len(ref.images)} inputs')
    if not np.isfinite(args.margin) or args.margin < 1.25:
        parser.error('calibration margin must be finite and at least 1.25')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    exact, samples = {}, [[] for _ in ref.SITES]
    exact_stats, old_stats = ref.fresh_stats(), ref.fresh_stats()
    with torch.inference_mode():
        for image in calibration:
            exact[image], _ = ref.forward(image, stats=exact_stats, samples=samples)
            ref.forward(image, np.ones(17), stats=old_stats)
        maxima = np.maximum(np.abs(exact_stats['ranges']).max(axis=1), np.abs(old_stats['ranges']).max(axis=1))
        bounds = np.maximum(0.025, np.ceil(maxima * args.margin / 0.025) * 0.025)
        original_fit = (ref.phase, ref.constant, ref.coeff)
        original_fits = [original_fit] * 17
        original_stats = [dict(sampled_max_error=ref.sampled_error)] * 17
        baseline = evaluate(calibration, exact, bounds, original_fits)
        manifest = dict(calibration_ids=calibration, validation_ids=validation, phase=ref.phase, degree=31,
                        B=20, pooling='AvgPool', model_training=False, labels_used=False,
                        margin=args.margin, bounds=bounds.tolist(), certificate=None,
                        selection_rule='all calibration inputs in bounds; highest calibration prediction agreement, then lowest logit RMSE',
                        hashes={str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in [ref.WEIGHTS, ref.INPUTS, ref.COEFFS, Path(__file__), Path(ref.__file__)]})
        candidates = [dict(name='bounds_only', calibration=baseline, fits=original_fits, site_stats=original_stats)]
        write_profile(output / 'bounds_only', bounds, original_fits,
                      dict(manifest, name='bounds_only', calibration=baseline, site_stats=original_stats))
        print('bounds_only', baseline['matches'], '/', baseline['total'], flush=True)
        for weight in [0.001, 0.01, 0.1]:
            for constraint in ['none', 'mean', 'split_mean']:
                name = f'{constraint}_w{weight}'
                fits, stats = [], []
                for site, bound in enumerate(bounds):
                    fit, stat = fit_coefficients(np.concatenate(samples[site]), bound, weight, constraint)
                    fits.append(fit); stats.append(stat)
                guard = all(s['coefficient_l1'] < 5 and s['sampled_max_error'] < 0.02 for s in stats)
                record = dict(name=name, uniform_weight=weight, bias_constraint=constraint,
                              fits=fits, site_stats=stats, guard_pass=guard)
                if guard:
                    result = evaluate(calibration, exact, bounds, fits)
                    record['calibration'] = result
                    if result['valid'] == len(calibration): candidates.append(record)
                    print(name, result['matches'], '/', result['total'], 'RMSE', result['mean_logit_rmse'], flush=True)
                else: print(name, 'rejected by sampled-error/coefficient guard', flush=True)
                metadata = dict(manifest, **{k: v for k, v in record.items() if k != 'fits'})
                write_profile(output / name, bounds, fits, metadata)
        add_sensitive_candidates(candidates, calibration, exact, bounds, original_fits, original_stats, manifest, output)
        valid = [c for c in candidates if c['calibration']['valid'] == len(calibration)]
        if not valid: raise RuntimeError('no profile satisfies calibration bounds')
        chosen = min(valid, key=lambda c: (-c['calibration']['matches'], c['calibration']['mean_logit_rmse']))
        frozen = dict(manifest, **{k: v for k, v in chosen.items() if k != 'fits'})
        # Freeze before evaluating any validation outputs.
        write_profile(output / 'selected', bounds, chosen['fits'], frozen)
        (output / 'selection.json').write_text(json.dumps(frozen, indent=2) + '\n')
        bias_candidates = [c for c in valid if c.get('bias_constraint') in ('mean', 'split_mean', 'split_mean_sensitive')]
        chosen_bias = min(bias_candidates, key=lambda c: (-c['calibration']['matches'], c['calibration']['mean_logit_rmse'])) if bias_candidates else None
        if chosen_bias:
            write_profile(output / 'selected_bias', bounds, chosen_bias['fits'],
                          dict(manifest, **{k: v for k, v in chosen_bias.items() if k != 'fits'}))
        for image in validation: exact[image], _ = ref.forward(image)
        validation_results = {}
        validation_candidates = [('old_d31', np.ones(17), original_fits),
                                 ('bounds_only', bounds, original_fits),
                                 ('selected', bounds, chosen['fits'])]
        if chosen_bias: validation_candidates.append(('selected_bias', bounds, chosen_bias['fits']))
        for name, fit_bounds, fits in validation_candidates:
            if not validation: continue
            result = evaluate(validation, exact, fit_bounds, fits)
            validation_results[name] = result
            print('validation', name, result['matches'], '/', result['total'], 'valid', result['valid'], flush=True)
        report = dict(selected=chosen['name'], selected_bias=chosen_bias['name'] if chosen_bias else None,
                      calibration=chosen['calibration'], validation=validation_results,
                      exact_logits={str(i): y.tolist() for i, y in exact.items()},
                      note='Validation does not participate in coefficient fitting or candidate ranking; repeated development validation is not a fresh final test.')
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
