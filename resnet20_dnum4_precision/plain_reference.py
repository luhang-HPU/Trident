#!/usr/bin/env python3
"""Export the independent FP64 reference; never fit on these images."""
import argparse
import contextlib
import io
import json
from pathlib import Path
import runpy
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path)
parser.add_argument("--count", type=int, default=10, help="number of images from index zero")
args = parser.parse_args()
source = Path(__file__).resolve().parent.parent / "resnet20/evaluate_functional_plain.py"
original_argv = sys.argv
try:
    sys.argv = [str(source), "--count", str(args.count), "--degree", "31", "--output",
                str(args.output.with_suffix(".sites.json"))]
    with contextlib.redirect_stdout(io.StringIO()):
        values = runpy.run_path(str(source))
finally:
    sys.argv = original_argv
result = {"method": "independent Torch FP64, frozen D31, B=40",
          "images": args.count, "logits": values["logits"].tolist(),
          "predictions": values["logits"].argmax(1).tolist()}
args.output.write_text(json.dumps(result, indent=2) + "\n")
print("D31 reference predictions:", result["predictions"])
