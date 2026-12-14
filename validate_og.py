import json, re, collections
d = json.load(open("outputs_opengraph/opengraph_ingest.json"))
nodes, edges = d["graph"]["nodes"], d["graph"]["edges"]
ids = [n["id"] for n in nodes]; idset = set(ids)
print("top-level keys:", list(d.keys()), "| metadata:", d.get("metadata"))
print("nodes", len(nodes), "edges", len(edges))
print("duplicate ids:", [i for i, c in collections.Counter(ids).items() if c > 1])
print("ids with colon:", [i for i in ids if ":" in i][:10])
print("no kinds:", [n["id"] for n in nodes if not n.get("kinds")][:10])
print("bad edge kinds:", {e["kind"] for e in edges if not re.fullmatch(r"[A-Za-z0-9_]+", e["kind"])})
print("dangling edges:", sum(e["start"]["value"] not in idset or e["end"]["value"] not in idset for e in edges))
print(collections.Counter(e["kind"] for e in edges))
print(collections.Counter(k for n in nodes for k in n["kinds"]))
