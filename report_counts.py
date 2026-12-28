"""Summarize an existing SARIF report locally without copying source or descriptions."""
import argparse
import json
from pathlib import Path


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
        result = counts(json.loads(args.report.read_text(encoding="utf-8-sig")))
    except (ValueError, OSError):
        parser.error("cannot read a complete SARIF 2.1.0 report with results")
    print(json.dumps(result, sort_keys=True))
