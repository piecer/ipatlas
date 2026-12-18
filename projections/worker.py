"""Reconcile the current rollup generation against the authoritative inventory."""
import argparse
from datetime import datetime


def refresh(db, as_of: datetime, *, bulk=False) -> int:
    """Return the new generation; the caller owns the transaction."""
    if not isinstance(as_of, datetime) or as_of.utcoffset() is None:
        raise ValueError("as_of must be a timezone-aware datetime")
    sql = "SELECT ipam.refresh_rollup_bulk(%s)" if bulk else "SELECT ipam.refresh_rollup(%s)"
    return db.execute(sql, (as_of,)).fetchone()[0]


def main() -> None:
    import psycopg

    parser = argparse.ArgumentParser(description="Rebuild and publish one IPAM rollup generation.")
    parser.add_argument('--bulk', action='store_true', help='Use dense inventory aggregation (migration 013)')
    args = parser.parse_args()
    with psycopg.connect() as db:
        if db.execute("SELECT to_regclass('ipam.observation_audit')").fetchone() != (None,):
            parser.error('Use ops.observations publish for audited account databases')
        as_of = db.execute("SELECT statement_timestamp()").fetchone()[0]
        generation = refresh(db, as_of, bulk=args.bulk)
    print(f"generation={generation} as_of={as_of.isoformat()}")


if __name__ == "__main__":
    main()
