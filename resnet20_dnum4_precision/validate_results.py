#!/usr/bin/env python3
"""Check all 100 logits, actual moduli and level schedules of a ten-image run."""
import argparse
import json
import math
from pathlib import Path
import re
import statistics

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("results", type=Path)
parser.add_argument("reference", type=Path)
parser.add_argument("--stamp", required=True, help="exact run_timestamp from the trace")
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--carrier-degree", type=int, choices=(23, 31))
args = parser.parse_args()
reference = json.loads(args.reference.read_text())
assert len(reference["logits"]) == 10
rows = []
moduli = None
errors = []
for image in range(10):
    trace = args.results / f"resnet20_cifar10_image{image}_{args.stamp}.txt"
    try:
        text = trace.read_text()
        match = re.search(r"^final_logits:\s*(.+)$", text, re.M)
        if not match:
            raise ValueError("missing final logits")
        logits = list(map(float, match[1].split()))
        expected = reference["logits"][image]
        if len(logits) != 10 or len(expected) != 10 or not all(
                math.isfinite(x) for x in logits + expected):
            raise ValueError("invalid/nonfinite logits")
        q = list(map(int, re.search(r"^Q_primes:(.+)$", text, re.M)[1].split()))
        p = list(map(int, re.search(r"^P_primes:(.+)$", text, re.M)[1].split()))
        if ([x.bit_length() for x in q] != [38, 25, 24, 24] + [38] * 15
                or [x.bit_length() for x in p] != [40] * 5
                or math.ceil(len(q) / len(p)) != 4
                or sum(map(math.log2, q + p)) > 881):
            raise ValueError("modulus profile mismatch")
        if moduli is not None and moduli != (q, p):
            raise ValueError("moduli changed between images")
        moduli = (q, p)
        if "route=functional_relu logN=15 log_slots=14" not in text:
            raise ValueError("wrong ring/route")
        if args.carrier_degree is not None:
            if f"carrier_degree={args.carrier_degree} carrier_doublings=3" not in text:
                raise ValueError("carrier profile mismatch")
        calls = re.findall(r"^functional_relu site=(\d+).*input_level=(\d+) output_level=(\d+)", text, re.M)
        if calls != [(str(i), "2", "3") for i in range(19)]:
            raise ValueError("wrong activation count/level schedule")
        convolutions = re.findall(r"convolution level_consumption=(\d+) \((\d+) -> (\d+)\)", text)
        if convolutions != [("1", "3", "2")] * 19:
            raise ValueError("wrong convolution level schedule")
        maximum = max(abs(a - b) for a, b in zip(logits, expected))
        prediction = max(range(10), key=logits.__getitem__)
        plain_prediction = max(range(10), key=expected.__getitem__)
        seconds = int(re.search(r"^encrypted inference time : (\d+) ms", text, re.M)[1]) / 1000
        if "timing_mode=encrypted_only" not in text:
            raise ValueError("timing includes plaintext validation")
        passed = maximum <= 0.01 and prediction == plain_prediction
        rows.append(dict(image=image, prediction=prediction,
                         plain_prediction=plain_prediction, max_logit_error=maximum,
                         inference_seconds=seconds, passed=passed, trace=str(trace), logits=logits))
        if not passed:
            errors.append(f"image {image}: numerical/prediction target failed")
    except (OSError, ValueError, TypeError, AttributeError, IndexError) as error:
        errors.append(f"image {image}: {error}")

summary = dict(passed=len(rows) == 10 and not errors, images=len(rows),
               tolerance=0.01, carrier_degree=args.carrier_degree, errors=errors, images_data=rows,
               prediction_matches=sum(r["prediction"] == r["plain_prediction"] for r in rows),
               max_logit_error=max((r["max_logit_error"] for r in rows), default=None),
               mean_inference_seconds=statistics.mean(r["inference_seconds"] for r in rows) if rows else None)
if moduli:
    summary.update(N=32768, dnum=4, q=moduli[0], p=moduli[1],
                   log2_QP=sum(map(math.log2, moduli[0] + moduli[1])))
args.output.write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps({k: v for k, v in summary.items() if k not in ("images_data", "q", "p")}, indent=2))
raise SystemExit(0 if summary["passed"] else 1)
