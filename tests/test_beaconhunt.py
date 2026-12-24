import contextlib
import io
import json
import random
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import beaconhunt


def steady(count=30, every=60, jitter=0.1, size=300, seed=1):
    rng, now, events = random.Random(seed), 1_000_000.0, []
    for _ in range(count):
        events.append((now, size))
        now += every * (1 + rng.uniform(-jitter, jitter))
    return events


def human(count=60, seed=1):
    rng, now, events = random.Random(seed), 1_000_000.0, []
    for _ in range(count):
        events.append((now, rng.randint(200, 90_000)))
        now += rng.expovariate(1 / 60)
    return events


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = beaconhunt.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class ScoreTests(unittest.TestCase):
    def test_beacons_reach_the_default_reporting_score_across_many_seeds(self):
        for jitter in (0, 0.1, 0.2):
            lowest = min(beaconhunt.score(steady(jitter=jitter, seed=s))["score"] for s in range(200))
            self.assertGreaterEqual(lowest, 70, jitter)

    def test_human_browsing_scores_low_across_many_seeds(self):
        highest = max(beaconhunt.score(human(seed=s))["score"] for s in range(200))
        self.assertLess(highest, 70)

    def test_one_long_gap_does_not_hide_a_beacon(self):
        events = steady()
        events = events[:15] + [(t + 8 * 3600, size) for t, size in events[15:]]
        self.assertGreaterEqual(beaconhunt.score(events)["score"], 70)

    def test_too_few_events_or_a_single_burst(self):
        self.assertIsNone(beaconhunt.score(steady(count=5)))
        self.assertIsNone(beaconhunt.score([(1000 + i * 0.01, 10) for i in range(50)]))


class ReaderTests(unittest.TestCase):
    def read(self, *lines):
        reader = beaconhunt.Reader()
        return [event for event in map(reader.feed, lines) if event], reader.skipped

    def test_all_formats_agree(self):
        expected = [(1767225600.0, "10.0.0.5", "203.0.113.9", 443, 512)]
        self.assertEqual(self.read("time,src,dst,port,bytes", "2026-01-01T00:00:00Z,10.0.0.5,203.0.113.9,443,512")[0], expected)
        self.assertEqual(self.read("#separator \\x09", "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\torig_bytes",
                                   "1767225600.0\tC1\t10.0.0.5\t50000\t203.0.113.9\t443\t512", "#close")[0], expected)
        self.assertEqual(self.read('{"ts":1767225600.0,"id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.9","id.resp_p":443,"orig_bytes":512}')[0], expected)

    def test_bad_lines_are_counted(self):
        self.assertEqual(self.read("time,src,dst,port,bytes", "nonsense", "{broken")[1], 2)

    def test_missing_size(self):
        self.assertIsNone(self.read("time,src,dst,port,bytes", "1,a,b,443,-")[0][0][4])


class CommandTests(unittest.TestCase):
    def test_example_has_exactly_one_beacon(self):
        code, out, _ = run("scan", ROOT / "examples" / "conn.csv", "--json")
        self.assertEqual((code, [json.loads(row)["dst"] for row in out.splitlines()]), (1, ["203.0.113.66"]))
        self.assertEqual(run("scan", ROOT / "examples" / "conn.csv", "--allow", "203.0.113.66")[0], 0)

    def test_missing_file(self):
        self.assertEqual(run("scan", "no-such.csv")[0], 2)

    def test_watch_reports_a_beacon_as_it_forms(self):
        rows = [f"{t},10.0.0.5,203.0.113.66,443,{size}\n" for t, size in steady()]
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "conn.csv")
            log.write_text("time,src,dst,port,bytes\n" + "".join(rows[:3]))
            process = subprocess.Popen([sys.executable, str(ROOT / "beaconhunt.py"), "watch", str(log), "--json"],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                process.stderr.readline()
                time.sleep(0.6)
                with log.open("a") as handle:
                    handle.writelines(rows[3:])
                self.assertEqual(json.loads(process.stdout.readline())["dst"], "203.0.113.66")
            finally:
                process.kill()
                process.communicate()


if __name__ == "__main__":
    unittest.main()
