import unittest
from report import compact


class Report(unittest.TestCase):
    def test_summarize_only_aggregate_data(self):
        def sample(t):
            return dict(t=t, memory=10, pressure=0, tasks=9, available=200, events={},
                        mem={"anon":3,"file":4,"shmem":1}, cpu={"usage_usec":t*11,"throttled_usec":t*3})
        log = dict(run="a", samples=[sample(0),sample(1),sample(2)], errors=["local path"],
                   output=[{"progress":{}},{"terminal":10}], stop=None, unrelated="private")
        report = compact(log)
        self.assertNotIn("unrelated",report)
        self.assertNotIn("local path",str(report))
        self.assertEqual(report["output"],[{"terminal":10}])
        self.assertEqual(report["window"]["n"],3)
        self.assertEqual(report["window"]["cpu_delta"]["throttled_usec"],6)
        self.assertEqual(report["window"]["max_gap"],1)
