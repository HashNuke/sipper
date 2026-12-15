import unittest

import campaign


class ResidencyTest(unittest.TestCase):
    def test_fixed_comparisons_and_idle(self):
        for accounts in [1, 10, 100]:
            for calls in [0, 100]:
                params, budget = campaign.residency(accounts, calls)
                self.assertEqual(params, dict(profile="residency", accounts=accounts, calls=calls))
                self.assertEqual(budget, 300)
        for point in [(10, 10), (100, 1), (2, 0), (1, 201), (1, -1)]:
            with self.assertRaises(ValueError):
                campaign.residency(*point)

    def test_require_complete_plateau_and_peer(self):
        def span(value):
            return dict(n=60,min=value,max=value,sum=value*60)
        stats = {k:span(100) for k in ("calls","dialogs","managed")}
        for key in ("beam","rss","carriers","container","peer_rss"):
            stats[key] = span(1024)
        for key in ("transactions","by_ref","acks","late","probe_ms"):
            stats[key] = span(0)
        peer = dict(first_invites=100,success=100,failed=0,retransmissions=0,
                    status=0,service={"count":100,"max":4})
        row = dict(profile="residency",accounts=10,completed=100,peer=peer,
                   plateau_ms=60000,teardown_ms=9900,drain_ms=5000,retired=True,samples=stats)
        params,_ = campaign.residency(10,100)
        self.assertTrue(campaign.plateau(params,row))
        for change in ({"plateau_ms":59999},{"completed":99},{"peer":None},
                       {"peer":peer | {"success":99}},{"accounts":1},
                       {"samples":stats | {"calls":span(99)}},
                       {"samples":stats | {"container":span(0)}},
                       {"samples":stats | {"beam":{"n":59}}}):
            self.assertFalse(campaign.plateau(params,row | change))

    def test_soak_samples_cover_both_ends_and_check_the_discarded_middle(self):
        samples = [{"t":n} for n in [*range(320),*range(1470,1830)]]
        log = {"samples":samples, "seconds":1830,"sampling":dict(count=1830,max_gap=1,min_gap=1)}
        self.assertTrue(campaign.soak_samples(log))
        for change in ({"samples":samples[1:]},{"seconds":1850},
                       {"sampling":dict(count=1829,max_gap=2,min_gap=1)}):
            self.assertFalse(campaign.soak_samples(log | change))
