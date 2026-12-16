"""Reconcile the current rollup generation against the authoritative inventory."""
import argparse
from datetime import datetime


def refresh(db, as_of: datetime) -> int:
    """Return the new generation; the caller owns the transaction."""
    if not isinstance(as_of, datetime) or as_of.utcoffset() is None:
        raise ValueError("as_of must be a timezone-aware datetime")
    return db.execute("SELECT ipam.refresh_rollup(%s)", (as_of,)).fetchone()[0]


def main() -> None:
    import psycopg

    argparse.ArgumentParser(description="Rebuild and publish one IPAM rollup generation.").parse_args()
    with psycopg.connect() as db:
        as_of = db.execute("SELECT statement_timestamp()").fetchone()[0]
        generation = refresh(db, as_of)
    print(f"generation={generation} as_of={as_of.isoformat()}")


if __name__ == "__main__":
    main()
