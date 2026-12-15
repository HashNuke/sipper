import unittest
from campaign import verdict, next_rate, healthy


class CampaignTest(unittest.TestCase):
    def passing(self):
        return dict(profile="outbound",rate=20,duration=180,scheduled=3600,completed=3600,missed=0,rejected=0,
                    failures={},retired=True,peer={"first_invites":3600,"success":3600,"failed":0,"retransmissions":0},
                    udp={"rcvbuf_errors":0,"sndbuf_errors":0,"udp_errors":0,"no_port":0},
                    measured={"scheduled":{"count":2400,"over500":24}},
                    windows={"first":{"visible":{"n":30,"sum":1200}},
                             "last":{"visible":{"n":30,"sum":1230}}})

    def test_exact_thresholds(self):
        self.assertEqual(verdict(self.passing()),"pass")
        late = self.passing()
        late["measured"]["scheduled"]["over500"] += 1
        self.assertEqual(verdict(late),"fail")
        growing = self.passing()
        growing["windows"]["last"]["visible"]["sum"] += 1
        self.assertEqual(verdict(growing),"fail")
        missing = self.passing()
        missing["windows"]["last"]["visible"]["n"] -= 1
        self.assertEqual(verdict(missing),"inconclusive")

    def test_incomplete(self):
        self.assertEqual(verdict(self.passing() | {"retired":False}),"inconclusive")
        self.assertEqual(verdict(self.passing() | {"completed":3599}),"inconclusive")
        self.assertEqual(verdict(self.passing() | {"duration":10}),"inconclusive")
        partial = self.passing()
        partial["peer"]["success"] -= 1
        partial["peer"]["first_invites"] -= 1
        partial["measured"]["scheduled"]["count"] -= 1
        self.assertEqual(verdict(partial | {"completed":3599,"missed":1}),"fail")

    def test_search(self):
        self.assertEqual(next_rate({}),1)
        self.assertEqual(next_rate({1:["pass"]*2}),1)
        self.assertEqual(next_rate({1:["pass"]*3}),51)
        self.assertEqual(next_rate({1:["pass"]*3,51:["fail"]}),26)
        with self.assertRaises(ValueError):
            next_rate({1:["pass"]*3,51:["inconclusive"]})

    def test_preflight_schedule(self):
        from campaign import schedule
        params, budget = schedule("outbound", 51, 180)
        self.assertEqual(params, {"profile":"outbound","rate":51,"duration":180})
        self.assertEqual(budget,300)
        self.assertEqual(schedule("outbound",25,1800)[1],2100)
        for invalid in [("outbound",101,180),("outbound",0,180),("unknown",1,180),("idle",1,42)]:
            with self.assertRaises(ValueError):
                schedule(*invalid)

    def test_control_loss_is_inconclusive(self):
        from campaign import healthy
        row = self.passing() | {"profile":"peer","all":{"lag":{"count":3600,"max":5}}}
        self.assertTrue(healthy(row))
        self.assertFalse(healthy(row | {"missed":1}))
        self.assertFalse(healthy(row | {"udp":{"no_port":1}}))

    def test_require_matched_controls_for_each_point(self):
        from campaign import validated_history
        sample = self.passing() | {"rate":1,"scheduled":180,"completed":180,
                                 "peer":{"first_invites":180,"success":180,"failed":0,"retransmissions":0},
                                 "measured":{"scheduled":{"count":120,"over500":0}},
                                 "all":{"lag":{"count":180,"max":3}}}
        def log(profile, run):
            return dict(run=run, image="same", revision="same", stop=None, errors=[],
                        config={"profile":profile,"duration":180,"rate":1},
                        docker={"ExitCode":0,"OOMKilled":False},
                        output=[sample | {"profile":profile}])
        logs = [log("driver","a"),log("peer","b"),log("outbound","c")]
        self.assertEqual(validated_history(logs,"same")[0],{1:["pass"]})
        for bad in [logs[1:],logs + [logs[-1]], logs + [log("outbound","d") | {"image":"other"}],
                    logs + [log("outbound","d") | {"stop":"OOM"}]]:
            with self.assertRaises(ValueError):
                validated_history(bad,"same")

    def test_require_peer_dialog_and_schedule_counts(self):
        row = self.passing()
        row["peer"]["first_invites"] = 3599
        self.assertEqual(verdict(row),"inconclusive")
        row["profile"] = "peer"
        row["all"] = {"lag":{"count":3600,"max":5}}
        self.assertFalse(healthy(row))
        row["peer"]["first_invites"] = 3600
        row.update(scheduled=3599,completed=3599)
        row["peer"]["success"] = 3599
        row["all"]["lag"]["count"] = 3599
        self.assertFalse(healthy(row))
