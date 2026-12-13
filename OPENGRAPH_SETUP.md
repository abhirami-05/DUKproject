# BloodHound OpenGraph integration (PoC)

## Files added
- `config/opengraph_extension_schema.json`: custom node/relationship definitions for this project.
- `src/opengraph_exporter.py`: converts the fused NetworkX graph to the generic OpenGraph ingest shape.
- `src/main.py`: calls the new exporter while retaining the original custom exporter and pipeline.

## Run
From the project root, run the existing command:
```powershell
python src/main.py --ad input/AD_dataset.zip --network input/network_attack_graph.json --output outputs/
```
The pipeline additionally writes `outputs/opengraph_ingest.json`.

## Upload order
1. In BloodHound CE, open Administration -> OpenGraph Management -> Upload File.
2. Upload `config/opengraph_extension_schema.json` once.
3. Open Administration -> Data Collection -> File Ingest.
4. Upload `outputs/opengraph_ingest.json`.

The schema upload and graph-data ingest are separate operations. The graph payload is not a schema file.

## PoC limitations
- Current SharpHound input contains computer/domain data only; it does not provide actual user/group/session records for this dataset.
- Current network input contains hosts, CVEs, misconfigurations and network edges.
- No synthetic identity records are added by this change.
- A CVE record or graph connection is not proof that exploitation succeeded.
- Generic OpenGraph data in CE may be queried through Cypher but is not necessarily available to BloodHound's native pathfinding feature. Validate the imported graph in your CE 9.2.2 instance.
