import sys
rows={}
for f in sys.argv[1:]:
    for line in open(f):
        if not line.startswith("SUMMARY"): continue
        d=dict(kv.split("=",1) for kv in line.split()[1:] if "=" in kv)
        rows[d["label"]]=d
def g(d,k,default="-"): return d.get(k,default)
print("| config | wire B/win | burst100 KB | burst/queue | drops/win | qpeak ms p50 | msg loss % | lat p50/p99/max ms | conns w/ cc event per win (max) | lost pkts | dup |")
print("|---|---|---|---|---|---|---|---|---|---|---|")
for l,d in rows.items():
    lat = [k for k in d if k.endswith("_p50_ms") and k!="qpeak_ms_p50"][0].split("_")[0]
    print(f"| {l} | {int(float(g(d,'fwd_wireB/win','0')))//1000}K | {float(g(d,'burst100B','0'))/1000:.0f} | {g(d,'burst100/queue')} | {g(d,'drops/win')} | {g(d,'qpeak_ms_p50')} | {d['msg_loss%']} | {float(d[lat+'_p50_ms']):.0f}/{float(d[lat+'_p99_ms']):.0f}/{float(d[lat+'_max_ms']):.0f} | {d['conns_event/win']} ({d['conns_event_max']}) | {d['lost_pkts']} | {d['dup']} |")
