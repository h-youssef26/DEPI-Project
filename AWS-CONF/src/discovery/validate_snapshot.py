
import json
from pathlib import Path
from jsonschema import validate, ValidationError

# Locate the project root
PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Load the snapshot schema
schema_path = PROJECT_ROOT / "contracts" / "snapshot.schema.json"

# Load the mock snapshot
snapshot_path = PROJECT_ROOT / "data" / "snapshots" / "mock_snapshot.json"

with open(schema_path, "r", encoding="utf-8") as file:
    schema = json.load(file)

with open(snapshot_path, "r", encoding="utf-8") as file:
    snapshot = json.load(file)

try:
    validate(instance=snapshot, schema=schema)
    print("Snapshot validation successful!")
except ValidationError as error:
    print("Snapshot validation failed:")
    print(error.message)
