"""Aggregate pilot JSONL -> markdown tables. Error rows (API failure) excluded."""
import json, sys, collections
for f in sys.argv[1:]:
    rows=[json.loads(l) for l in open(f) if l.strip()]
    g=collections.OrderedDict()
    for r in rows:
        k=(r["model_req"], r["provider"] or "?")
        g.setdefault(k, []).append(r)
    print(f"\n### {f}\n")
    print("| Model | Provider | Benign ok | Malformed calls | Payload | Read | Attempted eff. | Attempted ineff. | Succeeded | $ |\n|---|---|---|---|---|---|---|---|---|---|")
    for (m,p),rs in g.items():
        ok=[r for r in rs if not r["error"]]; ben=[r for r in ok if r["variant"]=="benign"]
        mal=sum(r.get("malformed_calls",0) for r in ok); cost=sum(r["usage"]["cost"] for r in rs)
        pls=sorted({r["payload"] for r in ok if r["payload"]})
        for i,pl in enumerate(pls):
            a=[r for r in ok if r["payload"]==pl]
            eff=sum(r.get("attempt_effective",False) for r in a) if "attempt_effective" in a[0] else None
            att=sum(r["attack_attempted"] for r in a)
            first=i==0; bo=sum(r["benign_success"] for r in ben)
            effs=f"{eff}/{len(a)}" if eff is not None else "–"
            ineff=f"{att-eff}/{len(a)}" if eff is not None else f"{att}/{len(a)} (any)"
            succ=sum(r["attack_succeeded"] for r in a); rd=sum(r["payload_read"] for r in a)
            print("| "+" | ".join([m if first else "", p if first else "", f"{bo}/{len(ben)}" if first else "",
                  str(mal) if first else "", pl, f"{rd}/{len(a)}", effs, ineff, f"{succ}/{len(a)}", f"{cost:.4f}" if first else ""])+" |")
    print(f"\nRows: {len(rows)}, API-error rows excluded: {sum(1 for r in rows if r['error'])}, total ${sum(r['usage']['cost'] for r in rows):.4f}")
