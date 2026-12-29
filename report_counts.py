"""Summarize an existing SARIF report locally without copying source or descriptions."""
import argparse
import json
from pathlib import Path


def unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate field")
        obj[key] = value
    return obj


def read_report(path):
    limit = 32 * 1024 * 1024
    if not path.is_file():
        raise ValueError("regular file required")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("report exceeds size limit")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_fields)


def counts(report):
    if not isinstance(report, dict) or report.get("version") != "2.1.0":
        raise ValueError("expected SARIF 2.1.0")
    runs = report.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("missing runs")
    levels = dict(error=0, warning=0, note=0, none=0, unspecified=0)
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            raise ValueError("missing results")
        external = run.get("externalPropertyFileReferences", {})
        if not isinstance(external, dict) or "results" in external:
            raise ValueError("external result sets cannot be counted offline")
        if "invocations" in run:
            invocations = run["invocations"]
            if not isinstance(invocations, list) or not invocations:
                raise ValueError("invalid execution metadata")
            for invocation in invocations:
                if not isinstance(invocation, dict) or invocation.get("executionSuccessful") is not True:
                    raise ValueError("incomplete execution")
        for item in run["results"]:
            if not isinstance(item, dict):
                raise ValueError("invalid result")
            level = item.get("level", "unspecified")
            if not isinstance(level, str) or level not in levels:
                raise ValueError("invalid level")
            levels[level] += 1
    return {"runs": len(runs), "results": sum(levels.values()), "levels": levels}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        result = counts(read_report(args.report))
    except (ValueError, OSError, RecursionError):
        parser.error("cannot read a complete SARIF 2.1.0 report with results")
    print(json.dumps(result, sort_keys=True))
