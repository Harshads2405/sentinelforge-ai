"""Run scheduled evidence retention enforcement.

Example:
    python scripts/enforce_retention.py --batch-size 1000
"""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db import SessionLocal
from app.retention_service import enforce_evidence_retention


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args()
    with SessionLocal() as db:
        print({"expired_evidence": enforce_evidence_retention(db, batch_size=args.batch_size)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
