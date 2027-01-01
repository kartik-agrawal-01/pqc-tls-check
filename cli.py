"""Usage: python cli.py example.com [more.example.com ...] [--json] [--cbom out_dir]"""
import argparse, json, pathlib, sys
from pqccheck import assess, to_cbom

ICON = {"high": "[HIGH]", "medium": "[MED] ", "low": "[LOW] ", "ok": "[OK]  "}

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--cbom", metavar="DIR")
    a = ap.parse_args()
    out = []
    for h in a.hosts:
        try:
            r = assess(h)
        except Exception as e:  # noqa: BLE001
            print(f"{h}: could not connect ({e})", file=sys.stderr); continue
        out.append(r.to_dict())
        if a.cbom:
            d = pathlib.Path(a.cbom); d.mkdir(parents=True, exist_ok=True)
            (d / f"{h}.cbom.json").write_text(json.dumps(to_cbom(r), indent=2))
        if not a.json:
            t = r.tls
            print(f"\n{h}  score {r.score}/100  grade {r.grade}")
            print(f"  {t['tls_version']} {t['cipher']} | cert {t['key_type']}-{t['curve'] or t['key_size']} "
                  f"expires in {t['days_left']}d | issuer {t['issuer'][:60]}")
            print("  PQ groups: " + ", ".join(f"{k}={'yes' if v else 'no' if v is False else '?'}" for k, v in r.pq_groups.items()))
            for f in r.findings:
                print(f"  {ICON[f.severity]} {f.area}: {f.title}")
    if a.json:
        print(json.dumps(out, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
