"""Offline FP64 AvgPool ResNet50 reference for D31 calibration.

Network weights and B=120 stay fixed. This independent reference is cross-checked
against C++ in FUNCTIONAL_PROFILES.zh-CN.md; it is not used by encrypted inference.
"""
from pathlib import Path
import math

import numpy as np
import torch
import torch.nn.functional as F

ROOT = Path(__file__).resolve().parents[2]
torch.set_num_threads(4)
B = 120.0
BLOCKS = [3,4,6,3]
SITES = ['stem.relu1'] + [f'layer{stage}.block{block}.relu{activation}'
    for stage,count in enumerate(BLOCKS,1) for block in range(count) for activation in [1,2,3]]
WEIGHTS = ROOT / 'Trident/resnet50/pretrained_parameters/resnet50-11ad3fa6.pth'
COEFFS = ROOT / 'Trident/resnet20/functional_params/relu_d31.txt'
INPUTS = ROOT / 'Trident/resnet50/testFile/test_values.txt'
state = torch.load(WEIGHTS, map_location='cpu', weights_only=True)
state = {k: v.to(torch.float64) for k, v in state.items()}
# Match the exported decimal text actually consumed by C++, rather than silently
# calibrating against the slightly different original float32 checkpoint.
WEIGHT_FILES = []
for key,tensor in list(state.items()):
    if key.endswith('num_batches_tracked'):continue
    path = ROOT / 'Trident/resnet50/pretrained_parameters/resnet50_imagenet' / (key.replace('.', '_') + '.txt')
    values = np.fromfile(path, sep=' ', dtype=np.float64)
    assert values.size == tensor.numel(), (key, values.size, tensor.numel())
    state[key] = torch.from_numpy(values.reshape(tuple(tensor.shape)))
    WEIGHT_FILES.append(path)

words = COEFFS.read_text().split()
assert words[0] == 'RELU_TRIG_V1'
phase, degree, sampled_error, constant = map(float, words[1:5])
assert degree == 31
coeff = np.array(list(map(float, words[5:]))).reshape(31, 2)
images = np.fromfile(INPUTS, sep=' ', dtype=np.float64).reshape(-1, 3, 224, 224)
assert len(images) > 0


def trig(x, bound, fit=None):
    ph, c0, cs = (phase, constant, coeff) if fit is None else fit
    angle = x * (2 * math.pi * ph / bound)
    c, s = torch.cos(angle), torch.sin(angle)
    ck, sk = c, s
    result = torch.full_like(x, c0)
    for k, (a, b) in enumerate(cs):
        result.add_(ck, alpha=float(a)).add_(sk, alpha=float(b))
        if k != 30:
            ck, sk = ck * c - sk * s, sk * c + ck * s
    return result * bound


def conv_bn(x, conv, bn, stride=1):
    w = state[conv + '.weight']
    x = F.conv2d(x, w, stride=stride, padding=w.shape[-1] // 2)
    gain = state[bn + '.weight'] / torch.sqrt(state[bn + '.running_var'] + 1e-5)
    offset = (state[bn + '.bias'] - state[bn + '.running_mean'] * gain) / B
    return x * gain[None, :, None, None] + offset[None, :, None, None]


def forward(image_id, bounds=None, only_site=None, stats=None, samples=None, fits=None):
    site_id = 0
    violations = []

    def activation(x):
        nonlocal site_id
        site = site_id
        site_id += 1
        low, high = float(x.min()), float(x.max())
        exact = F.relu(x)
        if stats is not None:
            stats['ranges'][site][0] = min(stats['ranges'][site][0], low)
            stats['ranges'][site][1] = max(stats['ranges'][site][1], high)
        if samples is not None:
            flat = x.flatten()
            # Uniformly spaced deterministic sampling, no labels or logits used.
            index = torch.linspace(0, flat.numel() - 1, min(4096, flat.numel())).long()
            samples[site].append(flat[index].numpy().copy())
        if bounds is None or (only_site is not None and site != only_site):
            return exact
        bound = float(bounds[site])
        if max(abs(low), abs(high)) > bound:
            violations.append(dict(site=SITES[site], low=low, high=high, bound=bound))
        y = trig(x, bound, None if fits is None else fits[site])
        if stats is not None:
            error = y - exact
            n = error.numel()
            stats['error_count'][site] += n
            stats['error_sum'][site] += float(error.sum())
            stats['error_squared_sum'][site] += float((error * error).sum())
            stats['error_max'][site] = max(stats['error_max'][site], float(error.abs().max()))
        return y

    x = torch.from_numpy(images[image_id:image_id+1]) / B
    x = activation(conv_bn(x, 'conv1', 'bn1', 2))
    x = F.avg_pool2d(x, 3, 2, 1, count_include_pad=True)
    for stage,count in enumerate(BLOCKS,1):
        for block in range(count):
            p = f'layer{stage}.{block}'
            stride = 2 if stage > 1 and block == 0 else 1
            shortcut = x
            branch = activation(conv_bn(x, p + '.conv1', p + '.bn1', 1))
            branch = activation(conv_bn(branch, p + '.conv2', p + '.bn2', stride))
            branch = conv_bn(branch, p + '.conv3', p + '.bn3')
            if block == 0:
                shortcut = conv_bn(shortcut, p + '.downsample.0', p + '.downsample.1', stride)
            x = activation(branch + shortcut)
    assert site_id == 49
    logits = F.linear(x.mean((2, 3)) * B, state['fc.weight'], state['fc.bias'])[0].numpy()
    if not np.isfinite(logits).all():
        raise RuntimeError(f'nonfinite logits, image {image_id}')
    return logits, violations


def fresh_stats():
    return dict(ranges=[[math.inf, -math.inf] for _ in SITES], error_count=[0]*len(SITES),
                error_sum=[0.0]*len(SITES), error_squared_sum=[0.0]*len(SITES), error_max=[0.0]*len(SITES))
