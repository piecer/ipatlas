import unittest
from itertools import permutations

from observation import evaluate


AS_OF = "2026-04-01T00:00:00Z"
TARGET = {"vrf": "blue", "ip": "192.0.2.1"}
BASE = {**TARGET, "observed_at": AS_OF, "event_id": "01", "source": "flow"}


def reduce_at(events, **options):
    query = {**TARGET, "as_of": AS_OF, "covered": True, **options}
    return evaluate(events, **query)


class ObservationTests(unittest.TestCase):
    def test_missing(self):
        for covered, label in [(True, "QUIET"), (False, "UNKNOWN")]:
            with self.subTest(covered=covered):
                self.assertEqual(
                    reduce_at([], covered=covered),
                    {"activity": label, "last_seen": None, "source": None},
                )

    def test_current_observation_wins_without_coverage(self):
        self.assertEqual(
            reduce_at([BASE], covered=False),
            {"activity": "SEEN", "last_seen": AS_OF, "source": "flow"},
        )

    def test_inclusive_window_and_offset(self):
        event = {**BASE, "observed_at": "2026-03-02T09:00:00+09:00"}
        self.assertEqual(
            reduce_at([event]),
            {"activity": "SEEN", "last_seen": "2026-03-02T00:00:00Z", "source": "flow"},
        )
        self.assertEqual(reduce_at([event], window_days=29)["activity"], "QUIET")

    def test_stale_preserves_metadata(self):
        stamp = "2026-03-01T23:59:59.999999Z"
        for covered, label in [(True, "QUIET"), (False, "UNKNOWN")]:
            with self.subTest(covered=covered):
                self.assertEqual(
                    reduce_at([{**BASE, "observed_at": stamp}], covered=covered),
                    {"activity": label, "last_seen": stamp, "source": "flow"},
                )

    def test_future_excluded_at_historical_cutoff(self):
        future = {**BASE, "observed_at": "2026-04-01T00:00:00.000001Z", "event_id": "02"}
        self.assertEqual(reduce_at([future]), reduce_at([]))
        self.assertEqual(reduce_at([BASE, future]), reduce_at([BASE]))

    def test_duplicate_ties_and_out_of_order(self):
        older = {**BASE, "observed_at": "2026-03-20T00:00:00Z", "event_id": "00"}
        tied = {**BASE, "source": "radius"}
        expected = {"activity": "SEEN", "last_seen": AS_OF, "source": "radius"}
        for batch in permutations([BASE, older, tied]):
            self.assertEqual(reduce_at(iter(batch + (BASE,))), expected)

    def test_isolation_including_malformed_payloads_from_other_keys(self):
        self.assertEqual(
            reduce_at([{**BASE, "vrf": "red"}, {**BASE, "ip": "192.0.2.2"},
                       {"vrf": "red"}, {**TARGET, "ip": "192.0.2.2"}]),
            reduce_at([]),
        )

    def test_invalid_data_cannot_prove_quiet(self):
        for bad in [
            None, {}, {**BASE, "ip": "bad"}, {**BASE, "source": " "},
            {**BASE, "event_id": None}, {**BASE, "observed_at": "2026-03-30T00:00:00"},
            {**BASE, "observed_at": "2026-02-30T00:00:00Z"},
            {**BASE, "observed_at": "2026-03-30T00:00:00+00:60"},
        ]:
            with self.subTest(bad=bad):
                self.assertEqual(reduce_at([bad]), reduce_at([], covered=False))
                self.assertEqual(reduce_at([bad, BASE]), reduce_at([BASE]))

    def test_invalid_query_fails_before_reading_data(self):
        for options in [
            {"window_days": 0}, {"window_days": True}, {"window_days": 1.5},
            {"covered": 1}, {"ip": "2001:db8::1"}, {"vrf": " "},
            {"as_of": "2026-04-01"}, {"ip": 1}, {"ip": "192.0.2.1/32"},
        ]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                reduce_at([], **options)


if __name__ == "__main__":
    unittest.main()
