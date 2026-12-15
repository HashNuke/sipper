import unittest
from campaign import verdict, next_rate, healthy


class CampaignTest(unittest.TestCase):
    def passing(self):
        return dict(profile="outbound",rate=20,duration=180,scheduled=3600,started=3600,admitted=3600,connected=3600,censored=0,failed_terminal=0,measured_lost=0,drain_ms=32000,completed=3600,missed=0,rejected=0,
                    failures={},retired=True,peer={"status":0,"service":{"count":3600,"max":3},"first_invites":3600,"success":3600,"failed":0,"retransmissions":0},
                    udp={"rcvbuf_errors":0,"sndbuf_errors":0,"udp_errors":0,"no_port":0},
                    measured={"scheduled":{"count":2400,"over500":24,"max":550}},
                    windows={"warm":{"visible":{"n":60}},"middle":{"visible":{"n":60}},"first":{"visible":{"n":30,"sum":1200}},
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
        partial["peer"]["service"]["count"] -= 1
        partial.update(started=3599,admitted=3599,connected=3599,measured_lost=1)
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
        row["measured"]["scheduled"].update(max=10,over500=0)
        self.assertTrue(healthy(row))
        self.assertFalse(healthy(row | {"missed":1}))
        self.assertFalse(healthy(row | {"udp":{"no_port":1}}))

    def test_require_matched_controls_for_each_point(self):
        from campaign import validated_history
        sample = self.passing() | {"rate":1,"scheduled":180,"completed":180,
                                 "peer":{"first_invites":180,"success":180,"failed":0,"retransmissions":0},
                                 "measured":{"scheduled":{"count":120,"over500":0}},
                                 "all":{"lag":{"count":180,"max":3}}}
        sample.update(started=180,admitted=180,connected=180)
        sample["peer"].update(status=0,service={"count":180,"max":3})
        sample["measured"]["scheduled"]["max"]=10
        def log(profile, run):
            from campaign import DRAIN
            gate = dict(scenarios={"rate":"a"},sipp_sha256="b",ready={"cpu_max":"200000 100000",
                        "memory_max":"1610612736","memory_swap_max":"0","pids_max":"256","interfaces":["lo"]})
            return dict(run=run, image="same", revision="same", stop=None, errors=[],
                        config={"profile":profile,"duration":180,"rate":1},
                        docker={"ExitCode":0,"OOMKilled":False},
                        cid=run*64,builder="b",base="base",gate=gate,flags="flags",versions="v",cpu_model="cpu",kernel="os",seconds=191,
                        samples=[{"t":t,"events":{}} for t in range(191)],
                        output=[{},{"drain_budget":DRAIN},sample | {"profile":profile}])
        logs = [log("driver","a"),log("peer","b"),log("outbound","c")]
        self.assertEqual(validated_history(logs,"same")[0],{1:["pass"]})
        from campaign import resume
        abort = log("driver","z") | {"stop":"interference"}
        with self.assertRaises(ValueError):
            resume([abort,*logs],"same",[])
        self.assertEqual(resume([abort,*logs],"same",["z"])[0],{1:["pass"]})
        failure = log("outbound","d")
        failure["output"][-1]["measured"] = {"scheduled":{"count":120,"over500":120}}
        with self.assertRaises(ValueError):
            resume([*logs,failure],"same",["d"])
        self.assertEqual(resume([*logs,failure],"same",[])[0],{1:["pass","fail"]})
        with self.assertRaisesRegex(ValueError,"repeated inconclusive"):
            resume([*logs,failure | {"errors":["diagnostic"]},failure | {"run":"e","stop":"cleanup"}],"same",["d","e"])
        for change in ({"stop":"cleanup race"},{"errors":["diagnostic"]},
                       {"docker":{"ExitCode":1,"OOMKilled":False}}):
            self.assertEqual(resume([*logs,failure | change],"same",["d"])[0],{1:["pass"]})
        unhealthy = log("peer","u")
        unhealthy["output"][-1]["missed"] = 1
        self.assertEqual(resume([unhealthy,*logs],"same",["u"])[0],{1:["pass"]})
        with self.assertRaisesRegex(ValueError,"repeated inconclusive"):
            resume([unhealthy,unhealthy | {"run":"v"},*logs],"same",["u","v"])
        with self.assertRaisesRegex(ValueError,"healthy control"):
            resume(logs,"same",["a"])
        for bad in [logs+[log("rate_delay","z")],logs[1:],logs + [logs[-1]], logs + [log("outbound","d") | {"image":"other"}],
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

    def test_slow_peer_is_not_a_valid_control(self):
        row = self.passing() | {"profile":"peer","all":{"lag":{"count":3600,"max":5}}}
        row["measured"]["scheduled"].update(over500=2400,max=720)
        self.assertFalse(healthy(row))

    def test_missing_evidence_cannot_reject_point(self):
        row = self.passing()
        row["peer"].update(success=3599,first_invites=3599)
        row.update(completed=3599, missed=1, measured={})
        self.assertEqual(verdict(row),"inconclusive")
        row = self.passing()
        row.pop("started",None)
        self.assertEqual(verdict(row),"inconclusive")

    def test_missing_watchdog_is_inconclusive(self):
        from campaign import validated_history
        sample = self.passing() | {"profile":"driver","rate":1,"scheduled":180,"completed":180,
                                 "all":{"lag":{"count":180,"max":3}}}
        log = dict(run="a",image="same",revision="same",stop=None,errors=[],
                   config={"profile":"driver","duration":180,"rate":1},
                   docker={"ExitCode":0,"OOMKilled":False},output=[sample])
        with self.assertRaises(ValueError):
            validated_history([log],"same")

    def test_require_faults_before_discovery(self):
        from campaign import qualifications
        with self.assertRaises(ValueError):
            qualifications([], "same")

    def test_real_fault_criteria(self):
        from campaign import detected
        delay = self.passing() | {"profile":"rate_delay"}
        self.assertFalse(detected(delay))
        delay["measured"]["scheduled"].update(over500=2400,p50=555)
        self.assertTrue(detected(delay))
        self.assertFalse(detected(delay | {"censored":1}))

    def test_control_sequential_budget(self):
        from campaign import DRAIN
        self.assertEqual(list(DRAIN.values()), [41000,47000,81000,86000,90000])

    def test_latest_qualification_and_complete_ordered_history(self):
        from campaign import inventory
        def run(profile, n):
            return dict(image="pin", run=str(n), created_ns=n,
                        config=dict(profile=profile, duration=180))
        old = run("smoke",1)
        stopped = run("smoke",2) | {"stop":"interference"}
        load = run("outbound",3)
        later = run("outbound",4)
        reports = [later,stopped,old,load,run("driver",5) | {"image":"other"}]
        self.assertEqual(inventory(reports,"pin",[load,later]),[stopped])
        for bad in ([later],[load],[later,load],[load,load],[]):
            with self.assertRaises(ValueError):
                inventory(reports,"pin",bad)


    def test_incomplete_inventory_is_not_silently_discarded(self):
        from campaign import inventory
        for log in (dict(image="pin",run="lost",created_ns=1),
                    dict(image="pin",run="lost",config={"profile":"smoke"})):
            with self.assertRaises(ValueError):
                inventory([log],"pin",[])
        builder = dict(image="pin",run="builder-a",status="built")
        self.assertEqual(inventory([builder],"pin",[]),[])
