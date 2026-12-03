"""Run every agentic contract module in its own isolated Python process.

These tests install synthetic open_webui modules for offline fixtures. Running
all modules in one interpreter makes their import caches order-dependent.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "backend" / "tests"
BACKEND = ROOT / "backend"
ALLOWED_SKIPS = {
    "test_agentic_gateway_attachments": {"test_actual_namespace_parser_text_pdf_image"},
    "test_agentic_gateway_sessions": {
        "test_actual_test_namespace_denies_host_files_network_and_git_mutation"
    },
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--expected-modules", type=int, default=68)
    parser.add_argument("--expected-tests", type=int, default=1084)
    args = parser.parse_args()

    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", args.expected_commit) or commit != args.expected_commit:
        raise SystemExit("governance source commit differs from expected candidate")
    modules = sorted(path.stem for path in TESTS.glob("test_agentic*.py"))
    if len(modules) != args.expected_modules:
        raise SystemExit(
            f"governance module inventory differs: {len(modules)} != {args.expected_modules}"
        )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    fixture = args.output_dir / "fixture"
    python = os.environ.get("ABIT_PYTHON", sys.executable)
    results = []
    for module in modules:
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join((str(TESTS), str(BACKEND)))
        env["WEBUI_SECRET_KEY"] = "ORCH21-GOVERNANCE-TEST-ONLY-2026-12-03"
        env["STATIC_DIR"] = str(fixture / module / "static")
        env["DATA_DIR"] = str(fixture / module / "data")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        Path(env["STATIC_DIR"]).mkdir(parents=True, exist_ok=True)
        Path(env["DATA_DIR"]).mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                [python, "-m", "unittest", "-v", module],
                cwd=BACKEND,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=900,
                check=False,
            )
            output, code = proc.stdout, proc.returncode
        except subprocess.TimeoutExpired as error:
            output = str(error.stdout or "") + "\nTIMEOUT\n"
            code = 124
        (args.output_dir / f"{module}.log").write_text(output)
        counts = re.findall(r"^Ran (\d+) tests? in ", output, re.M)
        skipped = re.findall(r"^OK \(skipped=(\d+)\)$", output, re.M)
        skipped_names = re.findall(
            r"^(test_[A-Za-z0-9_]+) \(.*\) \.\.\. skipped ", output, re.M
        )
        skip_count = int(skipped[-1]) if skipped else 0
        result = {
            "module": module,
            "exit_code": code,
            "tests": int(counts[-1]) if counts else None,
            "skipped": skip_count,
            "skipped_names": skipped_names,
            "unexpected_skip": skip_count != len(skipped_names)
            or not set(skipped_names).issubset(ALLOWED_SKIPS.get(module, set())),
        }
        results.append(result)
        print(
            f"{module}: exit={code} tests={result['tests']} skipped={skip_count}",
            flush=True,
        )
        if code != 0 or result["unexpected_skip"] or result["tests"] is None:
            print("\n".join(output.splitlines()[-80:]), flush=True)
    total = sum(result["tests"] or 0 for result in results)
    failures = [
        result
        for result in results
        if result["exit_code"] != 0
        or result["unexpected_skip"]
        or result["tests"] is None
    ]
    summary = {
        "schema": "abit.orch21.governance-isolated-modules.v1",
        "commit": commit,
        "modules": len(results),
        "tests": total,
        "skipped": sum(result["skipped"] for result in results),
        "failures": failures,
        "results": results,
    }
    (args.output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n"
    )
    print(
        json.dumps(
            {key: summary[key] for key in ("commit", "modules", "tests", "skipped", "failures")},
            sort_keys=True,
        ),
        flush=True,
    )
    if failures or total != args.expected_tests or summary["skipped"] != 2:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
