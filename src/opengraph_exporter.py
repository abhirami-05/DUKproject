"""Export the fused NetworkX graph as a BloodHound OpenGraph ingest payload.

The extension schema must be uploaded once in BloodHound Administration ->
OpenGraph Management. The generated payload is then uploaded separately via
Administration -> Data Collection -> File Ingest.

This exporter preserves provenance fields where they are primitive values.
It intentionally excludes nested raw objects and does not claim that a CVE
record proves successful exploitation.
"""
import json
import re


class OpenGraphExporter:
    NODE_KIND_MAP = {
        "ADComputer": "IAG_ADComputer",
        "ADDomain": "IAG_ADDomain",
        "NetworkHost": "IAG_NetworkHost",
        "CVE": "IAG_CVE",
        "Misconfiguration": "IAG_Misconfiguration",
    }

    def __init__(self, fused_graph):
        self.fused_graph = fused_graph

    @staticmethod
    def _safe_properties(attributes):
        """Keep only BloodHound-compatible primitive values and homogeneous arrays."""
        result = {}
        for key, value in attributes.items():
            if key in {"raw_attrs", "raw_properties", "sessions"}:
                continue
            if value is None:
                continue
            if isinstance(value, (str, bool, int)):
                result[key] = value
            elif isinstance(value, float):
                if value.is_integer():
                    result[key] = int(value)
                else:
                    result[key] = value
            elif isinstance(value, list) and value:
                if all(isinstance(item, str) for item in value):
                    result[key] = value
                elif all(isinstance(item, bool) for item in value):
                    result[key] = value
                elif all(isinstance(item, int) and not isinstance(item, bool) for item in value):
                    result[key] = value
                elif all(isinstance(item, (int, float)) and not isinstance(item, bool) for item in value):
                    result[key] = [float(item) for item in value]
        return result

    @staticmethod
    def _edge_kind(edge_data):
        raw = edge_data.get("relationship") or edge_data.get("connection") or "CONNECTED_TO"
        token = re.sub(r"[^A-Za-z0-9]+", "_", str(raw)).strip("_").upper()
        return "IAG_" + (token or "CONNECTED_TO")

    @staticmethod
    def _bh_id(node_id):
        # Prefix all project IDs to avoid collisions with native BloodHound objects.
        return "IAG::" + str(node_id)

    def build_payload(self):
        nodes = []
        for node_id, data in self.fused_graph.nodes(data=True):
            source_type = data.get("type", "Unknown")
            kind = self.NODE_KIND_MAP.get(source_type)
            if not kind:
                continue

            bh_id = self._bh_id(node_id)
            props = self._safe_properties(data)
            display_name = (
                data.get("fqdn_original")
                or data.get("name")
                or data.get("asset_label")
                or data.get("cve_id")
                or data.get("misconf_name")
                or str(node_id)
            )
            props["name"] = str(display_name)
            props["source_node_id"] = str(node_id)
            props["source_type"] = str(source_type)

            nodes.append({
                "id": bh_id,
                "kinds": [kind],
                "properties": props
            })

        edges = []
        for source, target, data in self.fused_graph.edges(data=True):
            source_type = self.fused_graph.nodes[source].get("type", "Unknown")
            target_type = self.fused_graph.nodes[target].get("type", "Unknown")
            if source_type not in self.NODE_KIND_MAP or target_type not in self.NODE_KIND_MAP:
                continue

            props = self._safe_properties(data)
            edges.append({
                "kind": self._edge_kind(data),
                "start": {"value": self._bh_id(source), "match_by": "id"},
                "end": {"value": self._bh_id(target), "match_by": "id"},
                "properties": props
            })

        return {"graph": {"nodes": nodes, "edges": edges}}

    def export_json(self, output_file):
        payload = self.build_payload()
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        return payload
