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

    def examples(self):
        from unittest.mock import patch
        from test_campaign import CampaignTest
        logs = []
        for i,mode in enumerate(("plain","timed","timed","plain","plain","timed")):
            row = CampaignTest().passing()
            row["measured"]["scheduled"]["p95"] = 20
            output = [row]
            if mode=="timed":
                output.append(dict(hotspots=[dict(function=f,calls=1,microseconds=5) for f in (
                    "Sipper.Endpoint.purge_invite_acks/2","Sipper.Endpoint.retain_ack_routes/3",
                    "Sipper.Endpoint.retire_dialogs/3","Sipper.Account.retire_monitored_call/4")],mailboxes=[],scans=201))
            logs.append(dict(image="one",cid=str(i),run=str(i),created_ns=i,stop=None,errors=[],
                             docker=dict(ExitCode=0,OOMKilled=False),config=campaign.diagnostic(mode,20)[0],output=output))
        return logs

    def test_require_matched_order_image_checks_and_successful_calls(self):
        from unittest.mock import patch
        logs = self.examples()
        with patch("campaign.verify",return_value="pin"):
            self.assertFalse(campaign.diagnostic_pairs(logs)["instrumentation_bound"])
            for edit in (dict(image="two"),dict(cid="0"),dict(stop="pressure"),dict(created_ns=0),
                         dict(config=campaign.diagnostic("timed",21)[0]),dict(output=logs[0]["output"])):
                with self.assertRaises(ValueError):
                    campaign.diagnostic_pairs(logs[:-1]+[logs[-1]|edit])

    def test_report_reconciled_throughput_loss_instead_of_dropping_it(self):
        from unittest.mock import patch
        logs = self.examples()
        for i in [1,2,5]:
            row = logs[i]["output"][0]
            row.update(completed=3300,connected=3300,admitted=3300,started=3300,missed=300,measured_lost=300)
            row["measured"]["scheduled"]["count"] -= 300
            row["peer"].update(success=3300,first_invites=3300)
            row["peer"]["service"]["count"] = 3300
        with patch("campaign.verify", return_value="pin"):
            result = campaign.diagnostic_pairs(logs)
            self.assertTrue(result["instrumentation_bound"])
            self.assertEqual(result["verdicts"].count("fail"),3)

    def test_incomplete_hotspots_or_scans_do_not_support_attribution(self):
        from unittest.mock import patch
        for change in ({"scans":2},{"hotspots":[{"calls":1}]},{"mailboxes":[{}]}):
            logs = self.examples()
            logs[-1]["output"][-1].update(change)
            with patch("campaign.verify",return_value="pin"), self.assertRaises(ValueError):
                campaign.diagnostic_pairs(logs)

    def test_qualification_headroom_and_all_attempts_are_required(self):
        from unittest.mock import patch
        logs = self.examples()
        controls = [dict(logs[0],created_ns=i-2,cid=str(i-2),run=str(i-2),
                         config=campaign.schedule(p,20,180)[0],
                         output=[dict(logs[0]["output"][0],profile=p)])
                    for i,p in enumerate(("driver","peer"))]
        with self.assertRaises(ValueError):
            campaign.diagnostic_inventory(logs,"one",20)
        with patch("campaign.qualifications",return_value={}),patch("campaign.verify",return_value="pin"),patch("campaign.healthy",return_value=True):
            with self.assertRaises(ValueError):
                campaign.diagnostic_inventory(logs,"one",20)
            self.assertEqual(campaign.diagnostic_inventory(controls+logs,"one",20),logs)
            self.assertEqual(campaign.diagnostic_inventory(controls,"one",20,next_mode="plain"),[])
            for bad in (logs+[logs[-1]], logs[:-1], [dict(logs[0],stop="pressure")]+logs):
                with self.assertRaises(ValueError):
                    campaign.diagnostic_inventory(controls+bad,"one",20)
            with self.assertRaises(ValueError):
                campaign.diagnostic_inventory(controls,"one",20,next_mode="timed")

    def test_require_qualification_before_fixtures_and_verify_their_gate(self):
        with self.assertRaises(ValueError):
            campaign.fixture_gate([], "one")
        with self.assertRaises(ValueError):
            campaign.verify_fixtures({"config":{"profile":"fixtures"}}, {})
