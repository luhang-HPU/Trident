"""Reproduce the frozen identity refresh fit; does not read model data."""
from pathlib import Path
import numpy as np

phase, degree = 0.35, 15
x = np.cos(np.pi * (np.arange(32768) + 0.5) / 32768)
harmonics = np.arange(1, degree + 1)
matrix = np.sin(2 * np.pi * phase * x[:, None] * harmonics)
coefficients = np.linalg.lstsq(matrix, x, rcond=1e-13)[0]
grid = np.linspace(-1, 1, 65537)
error = float(np.max(np.abs(np.sin(2 * np.pi * phase * grid[:, None] * harmonics) @ coefficients - grid)))
assert error < 1e-6
output = Path(__file__).with_name('identity_d15.txt')
output.write_text('RELU_TRIG_V1\n' + f'{phase:.17g} {degree} {error:.17g}\n0\n' +
                  ''.join(f'0 {value:.17g}\n' for value in coefficients))
print(f'{output}: sampled_identity_error={error:.12g}, phase={phase}')
