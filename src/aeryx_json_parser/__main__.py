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
    # A complete source Xray profile can be retained even when none of its
    # outbounds can be indexed as standalone nodes. Let the JSON builder publish
    # that intact profile, but only when every configured source was processed cleanly.
    preserved_profiles = int(counts.get("source_profiles_preserved", 0) or 0)
    clean_profile_only = (
        parsed_nodes <= 0
        and preserved_profiles > 0
        and int(counts.get("source_errors", 0) or 0) == 0
        and int(counts.get("source_parse_errors", 0) or 0) == 0
        and not bool(counts.get("source_processing_incomplete", False))
    )
    if parsed_nodes <= 0 and not clean_profile_only: return 1
    if clean_profile_only: return 0
    if report.get("publish",{}).get("status","").startswith("safety_stop"): return 3
    return 0

if __name__=="__main__": raise SystemExit(main())
