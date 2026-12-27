from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from .pipeline import run_pipeline, DEFAULT_CONFIG, DEFAULT_SOURCES

def main() -> int:
    p=argparse.ArgumentParser(prog="AeryxJSON-Parser",description="AeryxVPN single JSON subscription parser with country groups and native Xray balancers")
    p.add_argument("--config",type=Path,default=DEFAULT_CONFIG,help="settings YAML")
    p.add_argument("--sources",type=Path,default=DEFAULT_SOURCES,help="source list (TXT: URL per line, optional | Header: value) or legacy YAML")
    p.add_argument("--check",choices=("proxy","tcp","none"),default=None,help="legacy compatibility flag; no network or tunnel checks are performed")
    p.add_argument("--workers",type=int,default=None,help="legacy compatibility option; parsing uses fetch workers from settings")
    p.add_argument("--max-runtime",type=int,default=None,help="hard global runtime budget in seconds")
    p.add_argument("--force-publish",action="store_true",help="legacy compatibility option; no node-count threshold is applied")
    p.add_argument("--no-routing-refresh",action="store_true",help="do not update Happ routing timestamp/deeplink")
    args=p.parse_args()
    try:
        report=run_pipeline(args.config,args.sources,args.check,args.workers,args.max_runtime,args.force_publish,not args.no_routing_refresh)
    except KeyboardInterrupt:
        print("Interrupted; existing final subscription is preserved.",file=sys.stderr); return 130
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}",file=sys.stderr); return 2
    counts=report.get("counts",{})
    parsed_nodes = int(counts.get("parsed_nodes", 0) or 0)
    candidate_nodes = int(counts.get("candidate_nodes", 0) or 0)
    print(json.dumps({"publish":report.get("publish",{}).get("status","not_published"),
                      "parsed_nodes":parsed_nodes,
                      "candidate_nodes":candidate_nodes,
                      "elapsed_seconds":counts.get("total_elapsed_seconds"),
                      "report":"output/validation_report.json"},ensure_ascii=False,indent=2))
    # Deduplication was removed: unique_nodes is no longer a pipeline metric.
    # A successful parse is measured by parsed_nodes; publication safety has its
    # own exit code below and must not be confused with an empty parse result.
    if parsed_nodes <= 0: return 1
    if report.get("publish",{}).get("status","").startswith("safety_stop"): return 3
    return 0

if __name__=="__main__": raise SystemExit(main())
