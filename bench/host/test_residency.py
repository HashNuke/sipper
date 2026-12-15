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
        stats = {k:span(100) for k in ("calls","dialogs","managed","owner_monitors")}
        for key in ("beam","rss","carriers","container","container_anon","container_file","container_shmem","peer_rss"):
            stats[key] = span(1024)
        for key in ("transactions","by_ref","acks","ack_groups","late","probe_ms","pending","udp_pins","owed_answers","worker_queue","account_queue","endpoint_queue"):
            stats[key] = span(0)
        peer = dict(first_invites=100,success=100,failed=0,retransmissions=0,
                    status=0,service={"count":100,"max":4})
        row = dict(profile="residency",accounts=10,completed=100,peer=peer,
                   plateau_ms=60000,teardown_ms=9900,drain_ms=5000,retired=True,samples=stats)
        params,_ = campaign.residency(10,100)
        self.assertTrue(campaign.plateau(params,row))
        for missing in ("ack_groups","container_anon","container_file","container_shmem"):
            incomplete = {k:v for k,v in stats.items() if k != missing}
            self.assertFalse(campaign.plateau(params,row | {"samples":incomplete}))
        for change in ({"plateau_ms":59999},{"completed":99},{"peer":None},
                       {"peer":peer | {"success":99}},{"accounts":1},
                       {"samples":stats | {"calls":span(99)}},
                       {"samples":stats | {"pending":span(1)}},
                       {"samples":stats | {"ack_groups":span(1)}},
                       {"samples":stats | {"worker_queue":span(4096)}},
                       {"samples":stats | {"owner_monitors":span(99)}},
                       {"samples":stats | {"container":span(0)}},
                       {"samples":stats | {"beam":{"n":59}}}):
            self.assertFalse(campaign.plateau(params,row | change))

    def test_soak_samples_cover_both_ends_and_check_the_discarded_middle(self):
        samples = [{"t":n} for n in [*range(320),*range(1480,1900)]]
        log = {"samples":samples, "release":6,"seconds":1900,"sampling":dict(count=1900,max_gap=1,min_gap=1)}
        self.assertTrue(campaign.soak_samples(log))
        for change in ({"samples":samples[1:]},{"seconds":1850},
                       {"sampling":dict(count=1829,max_gap=2,min_gap=1)}):
            self.assertFalse(campaign.soak_samples(log | change))

    def test_idle_plateau_and_interrupted_watchdog(self):
        params,_ = campaign.residency(1,0)
        stats = {k:dict(n=60,min=0,max=0) for k in
                 ("calls","dialogs","managed","acks","ack_groups","by_ref","transactions","late","probe_ms",
                  "owner_monitors","owed_answers","pending","udp_pins","account_queue",
                  "endpoint_queue","worker_queue")}
        for key in ("beam","rss","carriers","container","container_anon","container_file","container_shmem"):
            stats[key] = dict(n=60,min=1,max=1)
        row = dict(profile="residency",accounts=1,completed=0,peer=None,
                   plateau_ms=60000,teardown_ms=0,drain_ms=50,retired=True,samples=stats)
        self.assertTrue(campaign.plateau(params,row))
        with self.assertRaises(ValueError):
            campaign.verify_residency({"config":params,"output":[row],"samples":[]})

    def test_soak_reconciles_cohorts_and_distinguishes_loss(self):
        windows = {key:{"visible":{"n":n},"carriers":{"n":n}} for key,n in
                   (("first",300),("middle",1200),("last",300))}
        row = dict(profile="outbound",rate=1,duration=1800,scheduled=1800,started=1800,
                   completed=1800,connected=1800,admitted=1800,failed_terminal=0,
                   failures={},missed=0,rejected=0,censored=0,measured_lost=0,cohort_lost={},
                   retired=True,drain_ms=32001,udp={"udp_errors":0},windows=windows,
                   peer=dict(first_invites=1800,success=1800,failed=0,retransmissions=0,
                             status=0,service={"count":1800}),
                   cohorts={k:{"scheduled":{"count":v["visible"]["n"]}} for k,v in windows.items()})
        self.assertEqual(campaign.soak_verdict(row),"pass")
        self.assertEqual(campaign.soak_verdict(row | {"udp":{"udp_errors":1}}),"fail")
        for change in ({"cohorts":{}},{"censored":1},{"retired":False},{"completed":1799},
                       {"peer":row["peer"] | {"success":1799}}):
            self.assertEqual(campaign.soak_verdict(row | change),"inconclusive")

    def test_require_matched_soak_pair_and_retirement(self):
        from unittest.mock import patch
        row = dict(profile="idle",rate=38,duration=1800)
        end = dict.fromkeys(campaign.RETAINED,0)
        idle = dict(image="a",cid="one",run="one",config=row,stop=None,errors=[],
                    docker={"ExitCode":0,"OOMKilled":False},output=[dict(retirement=end,carriers=5),row])
        live = row | {"profile":"outbound"}
        load = idle | dict(cid="two",run="two",config=live,output=[dict(retirement=end,carriers=7),live])
        with patch.object(campaign,"verify",return_value="pin"), patch.object(campaign,"soak_verdict",return_value="pass"):
            self.assertEqual(campaign.soak_pair(idle,load),["one","two"])
            for changed in ({"cid":"one"},{"image":"b"},{"output":[live]},
                            {"output":[dict(retirement=end | {"ack_groups":1},carriers=5),live]},
                            {"output":[dict(retirement=end | {"acks":1},carriers=5),live]}):
                with self.assertRaises(ValueError):
                    campaign.soak_pair(idle,load | changed)

    def test_require_every_attempt_in_the_matrix_including_aborts(self):
        def log(seq, accounts, calls):
            params,_ = campaign.residency(accounts,calls)
            return dict(image="a",run=str(seq),created_ns=seq,config=params,stop=None,errors=[])
        points = [(a,0) for a in (1,10,100)] + [
            p for p in ((1,100),(1,1),(1,200),(1,10),(1,50),(10,100),(100,100))
            for _ in range(3)]
        logs = [log(i,*p) for i,p in enumerate(points)]
        self.assertEqual(campaign.formal_inventory(logs[::-1],logs,"residency"),logs)
        abort = log(-1,1,0) | {"stop":"host pressure"}
        with self.assertRaises(ValueError):
            campaign.formal_inventory([abort,*logs],logs,"residency")
        self.assertEqual(campaign.formal_inventory([abort,*logs],[abort,*logs],"residency"),logs)
        for bad in (logs[1:],[*logs,log(40,1,0)],logs[::-1],
                    [*logs[:3],log(3,1,1),*logs[4:]]):
            with self.assertRaises(ValueError):
                campaign.formal_inventory(bad,bad,"residency")

    def test_all_soak_attempts_in_order(self):
        pair = [dict(config={"profile":p,"duration":1800,"rate":47},image="a",
                     run=p,created_ns=n,stop=None,errors=[]) for n,p in enumerate(("idle","outbound"))]
        self.assertEqual(campaign.formal_inventory(pair,pair,"soak"),pair)
        with self.assertRaises(ValueError):
            campaign.formal_inventory(pair,pair[::-1],"soak")
        with self.assertRaises(ValueError):
            campaign.formal_inventory(pair,pair[1:],"soak")

    def test_require_same_image_qualification_before_launch(self):
        import runpy
        import sys
        import watch
        from unittest.mock import patch
        from tempfile import TemporaryDirectory
        from pathlib import Path
        script = str(watch.ROOT / "bench/run")
        for args in (["residency","other"],["idle","other","--duration","1800"]):
            with (TemporaryDirectory() as root,
                  patch.object(watch,"RESULTS",Path(root)),
                  patch.object(watch,"trial",side_effect=AssertionError("premature launch")),
                  patch.object(sys,"argv",[script,*args]),
                  self.assertRaisesRegex(ValueError,"missing same-image")):
                runpy.run_path(script,run_name="__main__")

    def test_replay_uses_qualification_before_the_phase_even_after_diagnostic_controls(self):
        import json
        import runpy
        import sys
        import watch
        from unittest.mock import patch
        from tempfile import TemporaryDirectory
        from pathlib import Path
        script = str(watch.ROOT / "bench/report")
        for phase in ("residency","soak"):
            with TemporaryDirectory() as root:
                reports = [dict(config={"profile":p,"duration":180},image="a",
                                run=p,created_ns=n,stop=None,errors=[])
                           for n,p in enumerate(("preflight","idle","outbound","driver","peer","smoke"))]
                for log in reports[1:3]:
                    if phase == "residency":
                        log["config"] = campaign.residency(1,0)[0]
                    else:
                        log["config"].update(duration=1800,rate=47)
                files = [Path(root)/f"{i}.json" for i in range(len(reports))]
                for path, log in zip(files,reports):
                    path.write_text(json.dumps(log))
                with (patch.object(watch,"RESULTS",Path(root)),
                      patch.object(campaign,"qualifications") as qualify,
                      patch.object(campaign,"formal_inventory",return_value=reports[1:3]) as inventory,
                      patch.object(campaign,"soak_pair",return_value=[]),
                      patch.object(campaign,"comparison",return_value={}),
                      patch.object(sys,"argv",[script,"--"+phase,*map(str,files[1:3])])):
                    runpy.run_path(script,run_name="__main__")
                    qualify.assert_called_once_with([reports[0]],"a")
                    self.assertCountEqual(inventory.call_args.args[0],reports)
