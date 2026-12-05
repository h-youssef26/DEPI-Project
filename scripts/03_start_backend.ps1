# Run from: cci-platform\integrated.  Starts the API on http://127.0.0.1:8000  (docs of endpoints: README.md)
# Reads settings from .env.  Real AWS (read-only) when SNAPSHOT_SOURCE=aws.
python -m cci.backend --port 8000
