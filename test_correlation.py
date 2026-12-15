import sys, copy, csv, yaml
sys.path.insert(0, "src")
from dns_resolver import DNSResolver
from scoring import CandidateScorer

def ad(fqdn, os_name, fam, spns=True):
    s = fqdn.split(".")[0].lower()
    return {"fqdn_original": fqdn, "short_hostname": s, "operating_system": os_name,
            "os_family": fam, "spns": ["HOST/" + s.upper()] if spns else []}

def host(nid, ip, label, fam):
    return {"node_id": nid, "ip": ip, "asset_label": label, "os_family": fam}

HOSTS = [host("H1", "10.0.0.10", "srv-app01", "windows"),
         host("H2", "10.0.0.11", "srv-app02", "windows"),
         host("H3", "10.0.0.12", "Ubuntu Server 20.04 LTS", "linux"),
         host("H4", "10.0.0.13", "srv-db01", "windows"),
         host("H5", "10.0.0.14", "ws-finance01", "windows")]

MAP = {"SRV-APP01.CORP.LOCAL": "10.0.0.10", "SRV-APP02.CORP.LOCAL": "10.0.0.11",
       "LNX-WEB01.CORP.LOCAL": "10.0.0.12", "UBUNTU-SRV.CORP.LOCAL": "10.0.0.12"}

# (case, AD computer, expected class, expected host) - expected = design intent
CASES = [
 ("T1 exact DNS+name+OS", ad("SRV-APP01.CORP.LOCAL", "Windows Server 2019", "windows"), "matched", "H1"),
 ("T2 near-identical name, own DNS", ad("SRV-APP02.CORP.LOCAL", "Windows Server 2019", "windows"), "matched", "H2"),
 ("T3 name+OS+SPN, no DNS", ad("SRV-DB01.CORP.LOCAL", "Windows Server 2019", "windows"), "ambiguous", "H4"),
 ("T4 no counterpart", ad("SRV-LEGACY.CORP.LOCAL", "Windows Server 2012", "windows"), "unmatched", None),
 ("T5 Linux via DNS", ad("LNX-WEB01.CORP.LOCAL", "Ubuntu 20.04", "linux", spns=False), "matched", "H3"),
 ("T6 DNS hit but OS conflict", ad("UBUNTU-SRV.CORP.LOCAL", "Windows Server 2016", "windows"), "unmatched", None),
]

base = yaml.safe_load(open("config/correlation_config.yaml"))

def run(label, low=None):
    cfg = copy.deepcopy(base)
    if low is not None:
        cfg["thresholds"]["low_confidence_threshold"] = low
    sc = CandidateScorer(cfg, DNSResolver(fallback_mapping=MAP, use_system_dns=False))
    hi = cfg["thresholds"]["high_confidence_threshold"]
    lo = cfg["thresholds"]["low_confidence_threshold"]
    rows = []
    for name, a, exp, exp_host in CASES:
        s, hid = max((sc.evaluate_candidate(a, h)["score"], h["node_id"]) for h in HOSTS)
        cls = "matched" if s >= hi else "ambiguous" if s >= lo else "unmatched"
        ok = cls == exp and (exp_host is None or hid == exp_host)
        rows.append([label, name, exp, exp_host or "-", hid, s, cls, "PASS" if ok else "DIFF"])
    return rows

rows = run("default low=0.35") + run("sensitivity low=0.25", 0.25)
hdr = ["config", "case", "expected", "exp_host", "best_host", "score", "actual", "result"]
with open("test_results.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(hdr); w.writerows(rows)
for r in rows:
    print(" | ".join(str(x) for x in r))