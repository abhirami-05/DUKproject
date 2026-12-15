import sys
sys.path.insert(0, "src")
from ad_parser import ADParser
from network_parser import NetworkParser
a = ADParser("input/AD_dataset.zip").parse()
n = NetworkParser("input/network_attack_graph.json").parse()
print(a["computers"][0])
print(n["hosts"][0])