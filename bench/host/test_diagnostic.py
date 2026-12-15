import unittest

import campaign


class DiagnosticTest(unittest.TestCase):
    def test_only_one_factor_changes_in_the_matched_profile(self):
        for mode in ("plain","timed"):
            params,budget = campaign.diagnostic(mode,88)
            self.assertEqual(params,dict(profile="diagnostic",mode=mode,rate=88,duration=180))
            self.assertEqual(budget,300)
        for args in (("bad",88),("timed",101),("plain",0)):
            with self.assertRaises(ValueError):
                campaign.diagnostic(*args)

    def test_keep_instrumentation_out_of_baseline_at_more_than_five_percent(self):
        def row(n,p95):
            return dict(completed=n,duration=180,measured={"scheduled":{"p95":p95,"max":100}})
        control = [row(100,20)]*3
        self.assertFalse(campaign.instrumentation_bound(control,[row(95,21)]*3))
        self.assertTrue(campaign.instrumentation_bound(control,[row(94,20)]*2+[row(100,20)]))
        self.assertTrue(campaign.instrumentation_bound(control,[row(100,22)]*3))
        with self.assertRaises(ValueError):
            campaign.instrumentation_bound(control,[])

    def test_require_matched_order_image_checks_and_successful_calls(self):
        from unittest.mock import patch
        from test_campaign import CampaignTest
        logs = []
        for i,mode in enumerate(("plain","timed","timed","plain","plain","timed")):
            row = CampaignTest().passing()
            row["measured"]["scheduled"]["p95"] = 20
            output = [row]
            if mode=="timed":
                output.append(dict(hotspots=[dict(calls=1)],mailboxes=[],scans=201))
            logs.append(dict(image="one",cid=str(i),run=str(i),created_ns=i,stop=None,errors=[],
                             docker=dict(ExitCode=0,OOMKilled=False),config=campaign.diagnostic(mode,20)[0],output=output))
        with patch("campaign.verify",return_value="pin"):
            self.assertFalse(campaign.diagnostic_pairs(logs)["instrumentation_bound"])
            for edit in (dict(image="two"),dict(cid="0"),dict(stop="pressure"),dict(created_ns=0),
                         dict(config=campaign.diagnostic("timed",21)[0]),dict(output=logs[0]["output"])):
                with self.assertRaises(ValueError):
                    campaign.diagnostic_pairs(logs[:-1]+[logs[-1]|edit])
