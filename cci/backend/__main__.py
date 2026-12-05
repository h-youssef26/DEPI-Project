"""python -m cci.backend  -> start the API (127.0.0.1:8000 by default)."""
import argparse
import logging

from ..config import Settings, load_dotenv_file


def main():
    load_dotenv_file()
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    from .app import create_app
    app = create_app(Settings())
    app.config["start_workers"]()
    s = app.config["settings"]
    print(f"CCI backend: source={s.snapshot_source} read_profile={s.read_profile} region={s.region} "
          f"remediation={s.remediation_mode}")
    app.run(host=a.host, port=a.port, threaded=True)


if __name__ == "__main__":
    main()
