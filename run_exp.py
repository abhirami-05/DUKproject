import sys, json, yaml
sys.path.insert(0, "src")
from experiment_runner import run_experiments
cfg = yaml.safe_load(open("config/correlation_config.yaml"))
r = run_experiments("input/AD_dataset.zip", "input/network_attack_graph.json", cfg)
json.dump(r, open("experiment_results.json", "w"), indent=2)
for e in r["experiments"]:
    print(e["experiment_id"], e["experiment_name"], e["matched"], e["ambiguous"], e["unmatched"])