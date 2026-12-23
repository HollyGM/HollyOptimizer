import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import activity, notify, settings, space_map, watch, watch_agent, watch_rules
from core.measure import Measurement

GB = 1024 ** 3
DAY = 86400
T0 = 1_800_000_000
ROOT = Path(__file__).resolve().parent.parent


def item(size_gb, name="X", group="app", denied=0, freeable=None):
    return {
        "name": name, "group": group, "bytes": int(size_gb * GB), "denied": denied,
        "freeable": int((size_gb if freeable is None else freeable) * GB),
    }


class RulesTests(unittest.TestCase):
    def setUp(self):
        self.state = watch_rules.new_state(T0)

    def _measure(self, day, items, unidentified=0, muted=(), access=True):
        return [
            alert["item_id"] for alert in watch_rules.evaluate(
                self.state, now=T0 + day * DAY, items=items,
                unidentified=int(unidentified * GB), muted=muted, access=access,
            )
        ]

    def test_large_known_category_warns_on_the_first_measurement(self):
        items = {
            "ios_install_cache": item(194, "Instalações", "category"),
            "docker_containers": item(60, "Docker", "category"),
            "app:x": item(50),
        }
        self.assertEqual(self._measure(0, items), ["ios_install_cache"])
        self.assertEqual(self._measure(1, items), [])

    def test_slow_growth_is_measured_from_the_reference(self):
        days = [day for day in range(30) if self._measure(day, {"app:x": item(2 + day)})]
        self.assertEqual(days, [10, 20])

    def test_growth_text_has_the_start_date_and_both_numbers(self):
        self._measure(0, {"app:x": item(4, "Fotos")})
        alert = watch_rules.evaluate(
            self.state, now=T0 + 7 * DAY, items={"app:x": item(28, "Fotos")},
            unidentified=0, muted=(), access=True,
        )[0]
        self.assertIn("Fotos cresceu 24.00 GB desde", alert["title"])
        self.assertIn("28.00 GB", alert["title"])

    def test_copies_that_free_nothing_do_not_warn(self):
        items = {"google_drive_uploads": item(78, "Drive", "category", freeable=1)}
        self.assertEqual(self._measure(0, items), [])

    def test_size_warning_uses_what_would_be_freed(self):
        self._measure(0, {"coresimulator": item(40, "Simuladores", "category", freeable=12)})
        self.assertEqual(self.state["alerts"][0]["title"], "Simuladores ocupa 12.00 GB.")

    def test_making_or_deleting_a_copy_is_not_growth(self):
        for day, (size, freeable) in enumerate([(30, 30), (30, 0), (30, 30), (45, 30)]):
            self.assertEqual(self._measure(day, {"app:x": item(size, freeable=freeable)}), [])
        self.assertEqual(self._measure(5, {"app:x": item(45, freeable=45)}), ["app:x"])

    def test_reference_from_the_previous_version_is_accepted(self):
        self._measure(0, {"app:x": item(30)})
        del self.state["references"]["full"]["app:x"]["freeable"]
        self.assertEqual(self._measure(1, {"app:x": item(31)}), [])
        self.assertEqual(self._measure(2, {"app:x": item(41)}), ["app:x"])

    def test_warning_goes_away_when_the_item_frees_nothing(self):
        self._measure(0, {"coresimulator": item(12, group="category")})
        self._measure(1, {"coresimulator": item(12, group="category", freeable=0)})
        self.assertEqual(self.state["alerts"], [])

    def test_reference_follows_an_item_that_shrinks(self):
        self._measure(0, {"app:x": item(30)})
        self._measure(1, {"app:x": item(5)})
        self.assertEqual(self._measure(2, {"app:x": item(14)}), [])
        self.assertEqual(self._measure(3, {"app:x": item(15)}), ["app:x"])

    def test_item_that_disappears_counts_as_empty(self):
        self._measure(0, {"app:x": item(30)})
        self._measure(1, {})
        self.assertEqual(self._measure(2, {"app:x": item(12)}), ["app:x"])

    def test_item_that_appears_after_the_first_measurement_grew_from_zero(self):
        self._measure(0, {"app:x": item(1)})
        self.assertEqual(self._measure(1, {"app:x": item(1), "app:new": item(60)}), ["app:new"])

    def test_new_app_version_may_split_items_differently(self):
        self._measure(0, {"app:x": item(60)})
        with mock.patch.object(watch_rules, "BUILD", 999):
            self.assertEqual(self._measure(1, {"gradle_cache": item(60, group="category")}), [])
            self.assertEqual(
                self._measure(2, {"gradle_cache": item(75, group="category")}), ["gradle_cache"]
            )

    def test_size_swinging_around_the_limit_warns_once(self):
        sizes = (10.1, 9.9, 10.1, 9.8, 10.2)
        days = [
            day for day, size in enumerate(sizes)
            if self._measure(day, {"coresimulator": item(size, "S", "category")})
        ]
        self.assertEqual(days, [0])
        self._measure(6, {"coresimulator": item(1, "S", "category")})
        self.assertEqual(
            self._measure(7, {"coresimulator": item(10.1, "S", "category")}), ["coresimulator"]
        )

    def test_solved_item_leaves_the_screen_without_full_disk_access(self):
        self._measure(0, {"xcode_device_support": item(40, "Suporte", "category"),
                          "ios_install_cache": item(30, "Cache", "category")}, access=False)
        self._measure(1, {}, access=False)
        left = watch_rules.visible_alerts(self.state, now=T0 + DAY, muted=())
        # The install cache sits behind the permission: absent may mean unreadable.
        self.assertEqual([alert["item_id"] for alert in left], ["ios_install_cache"])

    def test_unknown_values_are_not_compared(self):
        self._measure(0, {"app:x": item(40)}, 20)
        alerts = watch_rules.evaluate(
            self.state, now=T0 + DAY, items={}, unidentified=None, muted=(), access=True,
            unknown={"app:x"},
        )
        self.assertEqual(alerts, [])
        self.assertEqual(self._measure(2, {"app:x": item(41)}, 21), [])

    def test_personal_trash_and_other_folders_never_warn(self):
        for group in ("personal", "trash", "other"):
            self._measure(0, {group: item(1, group=group)})
            self.assertEqual(self._measure(1, {group: item(90, group=group)}), [])

    def test_muted_item_stays_quiet_and_does_not_flood_later(self):
        self._measure(0, {"app:x": item(1)})
        self.assertEqual(self._measure(1, {"app:x": item(40)}, muted={"app:x"}), [])
        self.assertEqual(self._measure(2, {"app:x": item(41)}), [])
        self.assertEqual(self._measure(3, {"app:x": item(50)}), ["app:x"])

    def test_lost_and_returned_access_is_not_growth(self):
        full = {"google_drive_uploads": item(76, "Drive", "category"), "app:x": item(40)}
        blocked = {
            "google_drive_uploads": item(0, "Drive", "category", denied=1),
            "app:x": item(0, denied=1),
        }
        self._measure(0, full)
        self.assertEqual(self._measure(1, blocked, access=False), [])
        self.assertEqual(self._measure(2, full), [])

    def test_first_access_restarts_the_reference(self):
        self._measure(0, {"app:x": item(0, denied=1)}, access=False)
        self.assertEqual(self._measure(1, {"app:x": item(40)}), [])

    def test_partly_unreadable_item_does_not_lower_the_reference(self):
        self._measure(0, {"app:x": item(40)})
        self._measure(1, {"app:x": item(3, denied=2)})
        self.assertEqual(self._measure(2, {"app:x": item(40)}), [])

    def test_unidentified_space(self):
        self.assertEqual(self._measure(0, {}, 29), [])
        self.assertEqual(self._measure(1, {}, 31), [])
        self.assertEqual(self._measure(2, {}, 39), ["unidentified"])
        self.assertEqual(self._measure(3, {}, 45), [])
        self.assertEqual(self._measure(4, {}, 49), ["unidentified"])

    def test_large_unidentified_space_warns_on_the_first_measurement(self):
        self.assertEqual(self._measure(0, {}, 76), ["unidentified"])

    def test_solved_alert_leaves_the_screen_and_the_queue(self):
        big = {"ios_install_cache": item(34, "Instalações", "category")}
        self._measure(0, big)
        self.assertEqual(len(watch_rules.visible_alerts(self.state, now=T0, muted=())), 1)
        self.assertEqual(
            watch_rules.visible_alerts(self.state, now=T0, muted={"ios_install_cache"}), []
        )
        self._measure(1, {"ios_install_cache": item(1, "Instalações", "category")})
        self.assertEqual(watch_rules.visible_alerts(self.state, now=T0 + DAY, muted=()), [])
        self.assertEqual(watch_rules.take_notification(self.state, now=T0 + DAY, muted=()), "")

    def test_free_space_goal_repeats_every_three_days(self):
        days = [
            day for day in range(8)
            if watch_rules.check_goal(self.state, now=T0 + day * DAY, free=5 * GB, goal_gb=20)
        ]
        self.assertEqual(days, [0, 3, 6])
        watch_rules.check_goal(self.state, now=T0 + 8 * DAY, free=50 * GB, goal_gb=20)
        self.assertEqual(watch_rules.visible_alerts(self.state, now=T0 + 8 * DAY, muted=()), [])

    def test_one_notification_a_day_joining_the_reasons(self):
        watch_rules.check_goal(self.state, now=T0, free=5 * GB, goal_gb=20)
        self._measure(0, {"ios_install_cache": item(34, "Instalações", "category")})
        text = watch_rules.take_notification(self.state, now=T0, muted=())
        self.assertIn("Instalações", text)
        self.assertIn("5.00 GB livres", text)
        self._measure(0.5, {"coresimulator": item(12, "Simuladores", "category")})
        self.assertEqual(watch_rules.take_notification(self.state, now=T0 + DAY / 2, muted=()), "")
        self.assertIn(
            "Simuladores", watch_rules.take_notification(self.state, now=T0 + DAY, muted=())
        )
        self.assertEqual(watch_rules.take_notification(self.state, now=T0 + 3 * DAY, muted=()), "")

    def test_when_the_full_measurement_is_due(self):
        def due(hours, *, free=100, battery=False):
            return watch_rules.full_due(
                self.state, now=T0 + hours * 3600, free=free * GB, on_battery=battery
            )

        self.assertTrue(due(0))
        self.assertFalse(due(1, battery=True))
        self.assertTrue(due(72, battery=True))
        self.state.update(last_full=T0, last_full_free=100 * GB)
        self.assertFalse(due(23))
        self.assertTrue(due(24))
        self.assertTrue(due(1, free=90))
        # Freed space means something was cleaned: check what is still true.
        self.assertTrue(due(1, free=110))
        self.assertFalse(due(30, battery=True))
        self.assertTrue(due(73, battery=True))
        # A clock set backwards must not stop the watcher until it catches up.
        self.assertTrue(due(-48))
        self.state["cycle"] = {"started": T0, "access": True, "done": {}}
        self.assertTrue(due(1))


class RunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = self.temp.name
        self.items = [
            space_map.Item("a", "A", "app", ("/a",)), space_map.Item("b", "B", "app", ("/b",)),
        ]
        self.sent = []
        self.real_build = space_map.build_items
        for target, name, value in (
            (settings, "data_dir", lambda: self.home),
            (space_map, "data_dir", lambda: self.home),
            (activity, "data_dir", lambda: self.home),
            (watch, "data_dir", lambda: self.home),
            (space_map, "build_items", lambda *args: self.items),
            (space_map, "installed_apps", lambda: []),
            (space_map, "system_volumes_bytes", lambda: 0),
            (space_map, "get_disk_usage",
             lambda: {"total_bytes": 500 * GB, "free_bytes": 100 * GB}),
            (watch, "_on_battery", lambda: False),
            (watch, "check_full_disk_access", lambda: True),
            (watch, "get_disk_usage", lambda: {"total_bytes": 500 * GB, "free_bytes": 100 * GB}),
            (notify, "send", lambda title, body: self.sent.append(body) or True),
        ):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _tree(self, sizes, interrupted=()):
        calls = []

        def measure(root, **kwargs):
            calls.append(root)
            size = int(sizes[root] * GB)
            return Measurement(size, 1, 0, root not in interrupted, size)

        return mock.patch.object(space_map, "measure_tree", side_effect=measure), calls

    def test_interrupted_measurement_resumes_from_the_next_item(self):
        tree, calls = self._tree({"/a": 1, "/b": 2}, interrupted={"/b"})
        with tree:
            self.assertEqual(watch.run_once(now=T0), "partial")
        state = watch.load_state()
        self.assertEqual(list(state["cycle"]["done"]), ["a"])
        self.assertEqual(state["references"], {})
        tree, calls = self._tree({"/a": 1, "/b": 2})
        with tree:
            self.assertEqual(watch.run_once(now=T0 + 3600), "measured")
        self.assertEqual(calls, ["/b"])
        state = watch.load_state()
        self.assertIsNone(state["cycle"])
        self.assertEqual(state["last_full"], T0 + 3600)
        self.assertEqual(space_map.load_space_map()["measured_bytes"], 3 * GB)

    def test_growth_sends_one_notification(self):
        for day, size in ((0, 1), (1, 30)):
            tree, _ = self._tree({"/a": size, "/b": 0})
            with tree:
                watch.run_once(now=T0 + day * DAY)
        # 400 GB used and almost nothing measured is itself worth a warning.
        self.assertEqual(len(self.sent), 2)
        self.assertIn("não foram identificados", self.sent[0])
        self.assertIn("A cresceu", self.sent[1])

    def test_failed_measurement_still_warns_about_the_full_disk(self):
        low = {"total_bytes": 500 * GB, "free_bytes": 5 * GB}
        with mock.patch.object(watch, "get_disk_usage", return_value=low), \
             mock.patch.object(space_map, "measure_tree", side_effect=RuntimeError("x")), \
             mock.patch.object(watch, "record_issue"):
            self.assertEqual(watch.run_once(now=T0), "failed")
            self.assertEqual(watch.run_once(now=T0 + 3600), "failed")
        self.assertEqual(len(self.sent), 1)
        self.assertIn("5.00 GB livres", self.sent[0])
        self.assertTrue(watch.report(now=T0 + 4 * DAY)["overdue"])

    def test_killed_measurement_keeps_progress_and_the_next_run_warns_first(self):
        class Killed(BaseException):
            pass

        def measure(root, **kwargs):
            if root == "/b":
                raise Killed
            return Measurement(GB, 1, 0, True, GB)

        low = {"total_bytes": 500 * GB, "free_bytes": 5 * GB}
        with mock.patch.object(watch, "get_disk_usage", return_value=low), \
             mock.patch.object(space_map, "measure_tree", side_effect=measure):
            with self.assertRaises(Killed):
                watch.run_once(now=T0)
            self.assertEqual(list(watch.load_state()["cycle"]["done"]), ["a"])
            self.assertEqual(self.sent, [])
            with self.assertRaises(Killed):
                watch.run_once(now=T0 + 3600)
        self.assertEqual(len(self.sent), 1)

    def test_item_that_never_finishes_is_skipped(self):
        self.items.append(space_map.Item("c", "C", "app", ("/c",)))
        tree, _ = self._tree({"/a": 1, "/b": 50, "/c": 2}, interrupted={"/b"})
        with tree:
            outcomes = [watch.run_once(now=T0 + hour * 3600) for hour in range(3)]
        self.assertEqual(outcomes, ["partial", "partial", "measured"])
        self.assertNotIn("b", watch.load_state()["references"]["full"])
        self.assertEqual(self.sent, [])

    def test_resumed_measurement_checks_again_before_warning(self):
        self.items = [
            space_map.Item("ios_install_cache", "Instalações", "category", ("/a",)),
            space_map.Item("b", "B", "app", ("/b",)),
        ]
        tree, _ = self._tree({"/a": 50, "/b": 1}, interrupted={"/b"})
        with tree:
            watch.run_once(now=T0)
        tree, calls = self._tree({"/a": 0, "/b": 1})
        with tree:
            self.assertEqual(watch.run_once(now=T0 + 3600), "measured")
        self.assertEqual(calls, ["/b", "/a"])
        self.assertEqual(self.sent, [])

    def test_queued_alert_is_checked_again_before_it_is_sent(self):
        self.items = [space_map.Item("app:x", "X", "app", ("/a",))]
        state = watch_rules.new_state(T0)
        state.update(last_full=T0 + DAY, last_full_free=100 * GB, notified_ts=T0)
        watch_rules._add_alert(
            state, now=T0 + 60, item_id="app:x", name="X", title="X ocupa 12 GB.", detail="",
            nav="", size=12 * GB,
        )
        for size, expected in ((1, 0), (12, 1)):
            settings.write_json_atomic(watch._state_path(), state)
            tree, _ = self._tree({"/a": size})
            with tree:
                self.assertEqual(watch.run_once(now=T0 + DAY + 60), "checked")
            self.assertEqual(len(self.sent), expected)

    def test_cleaning_in_the_app_hides_the_alert_at_once(self):
        self.items = [space_map.Item("ios_install_cache", "I", "category", ("/a",))]
        tree, _ = self._tree({"/a": 50})
        with tree:
            watch.run_once(now=T0)
        self.assertIn("ios_install_cache",
                      [alert["item_id"] for alert in watch.report(now=T0 + 60)["alerts"]])
        with mock.patch.object(settings.time, "time", return_value=T0 + 60):
            settings.mark_watch_solved("ios_install_cache")
        self.assertNotIn("ios_install_cache",
                         [alert["item_id"] for alert in watch.report(now=T0 + 61)["alerts"]])

    def test_cleaning_through_the_window_marks_the_item(self):
        import hollyoptimizer_gui as gui

        real = {"bytes_moved": 9, "files_moved": 1, "moved": 1, "failed": 0, "errors": []}
        for key, result in (
            ("ios_install_cache", real), ("npm_cache", {**real, "failed": 1}),
            ("uv_cache", {**real, "moved": 0}),
        ):
            with mock.patch.object(gui, "clean_target", return_value=result):
                self.assertEqual(gui.JsApi().clean_junk(key), result)
        self.assertEqual(list(settings.load_settings()["watch_solved"]), ["ios_install_cache"])

    def test_failure_to_read_the_system_volumes_is_not_an_alert(self):
        used = {"total_bytes": 60 * GB, "free_bytes": 20 * GB}
        with mock.patch.object(space_map, "get_disk_usage", return_value=used):
            for hour, system in ((0, 25 * GB), (1, None)):
                tree, _ = self._tree({"/a": 1, "/b": 0})
                with tree, mock.patch.object(space_map, "system_volumes_bytes", return_value=system):
                    watch.run_once(now=T0 + hour * DAY)
        self.assertEqual(self.sent, [])
        self.assertEqual(space_map.load_space_map()["system_bytes"], 25 * GB)

    def test_app_keeps_its_identity_while_it_is_reinstalled(self):
        with tempfile.TemporaryDirectory() as home:
            Path(home, "Library/Application Support/Claude").mkdir(parents=True)
            app = {"name": "Claude", "bundle_id": "com.anthropic.claudefordesktop"}
            owners = {}
            for apps in ([app], [], [app]):
                ids = [entry.id for entry in self.real_build(home, (), apps, owners)]
                self.assertIn("app:com.anthropic.claudefordesktop", ids)
                self.assertNotIn("app:claude", ids)

    def test_quick_check_does_not_measure(self):
        tree, calls = self._tree({"/a": 1, "/b": 1})
        with tree:
            watch.run_once(now=T0)
            calls.clear()
            self.assertEqual(watch.run_once(now=T0 + 3600), "checked")
        self.assertEqual(calls, [])

    def test_damaged_state_starts_again(self):
        deep = {**watch_rules.new_state(T0), "references": {"full": 3}, "failures": 2}
        for damage in ("{", "[]", '{"version": 1, "references": 3, "alerts": "x"}'):
            Path(self.home, "watch.json").write_text(damage, encoding="utf-8")
            tree, _ = self._tree({"/a": 1, "/b": 1})
            with tree:
                self.assertEqual(watch.run_once(now=T0), "measured", damage)
        Path(self.home, "watch.json").write_text(json.dumps(deep), encoding="utf-8")
        tree, _ = self._tree({"/a": 1, "/b": 1})
        with tree, mock.patch.object(watch, "record_issue"):
            self.assertEqual(watch.run_once(now=T0), "failed")
            self.assertEqual(watch.run_once(now=T0 + 3600), "measured")

    def test_history_keeps_the_last_120_measurements(self):
        tree, _ = self._tree({"/a": 1, "/b": 1})
        with tree:
            for day in range(123):
                watch.run_once(now=T0 + day * DAY)
        self.assertEqual(len(watch.load_state()["history"]), 120)

    def test_app_scan_has_priority(self):
        tree, calls = self._tree({"/a": 1, "/b": 1})
        with tree, activity.app_scan(), activity.app_scan():
            self.assertTrue(activity.app_is_scanning())
            self.assertEqual(watch.run_once(now=T0), "busy")
        self.assertEqual(calls, [])
        self.assertFalse(activity.app_is_scanning())

    def test_progress_is_not_written_for_every_item(self):
        self.items = [space_map.Item(str(i), "X", "app", (f"/{i}",)) for i in range(300)]
        tree, _ = self._tree({f"/{i}": 0 for i in range(300)})
        with tree, mock.patch.object(watch, "_save", wraps=watch._save) as save:
            self.assertEqual(watch.run_once(now=T0), "measured")
        self.assertLess(save.call_count, 10)

    def test_waits_a_little_while_the_app_is_working(self):
        for outcomes, calls in ((["busy", "busy", "measured"], 3), (["busy"] * 99, 5)):
            with mock.patch.object(watch, "run_once", side_effect=outcomes) as run, \
                 mock.patch.object(watch.time, "sleep"), mock.patch.object(watch.signal, "alarm"), \
                 mock.patch.object(watch, "configure_logging"), \
                 mock.patch.object(watch, "BUSY_RETRIES", 4):
                self.assertEqual(watch.main(), 0)
            self.assertEqual(run.call_count, calls)

    def test_two_watchers_never_run_together(self):
        with activity.watch_run() as first, activity.watch_run() as second:
            self.assertEqual((first, second), (True, False))

    def test_status_for_the_dashboard(self):
        tree, _ = self._tree({"/a": 1, "/b": 1})
        with tree:
            watch.run_once(now=T0)
        status = watch.report(now=T0 + DAY)
        self.assertFalse(status["overdue"])
        self.assertEqual([alert["item_id"] for alert in status["alerts"]], ["unidentified"])
        self.assertTrue(watch.report(now=T0 + 4 * DAY)["overdue"])
        settings.set_watch_muted("unidentified", "Espaço não identificado", True)
        self.assertEqual(watch.report(now=T0 + DAY)["alerts"], [])
        self.assertEqual(settings.load_settings()["watch_muted"],
                         {"unidentified": "Espaço não identificado"})
        settings.set_free_space_goal(30)
        self.assertIn("unidentified", settings.load_settings()["watch_muted"])

    def test_background_mode_loads_nothing_that_cleans(self):
        code = (
            "import sys, runpy, os; sys.argv=['hollyoptimizer_gui.py','--vigia']\n"
            "import core.watch as w; w.main=lambda: 0\n"
            "try: runpy.run_path('hollyoptimizer_gui.py', run_name='__main__')\n"
            "except SystemExit as e: assert e.code == 0\n"
            "print(','.join(m for m in sys.modules if m=='webview' or m.startswith('core.')))"
        )
        output = subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=30
        )
        self.assertEqual(output.returncode, 0, output.stderr)
        loaded = set(output.stdout.strip().split(","))
        self.assertIn("core.watch", loaded)
        self.assertEqual(loaded & {
            "webview", "core.junk", "core.apps", "core.uninstaller", "core.duplicates",
            "core.large_files", "core.browser_cleaner", "core.dependencies", "core.simulators",
            "core.history", "core.startup", "core.memory",
        }, set())
        for name in ("watch", "watch_rules", "activity", "notify", "space_map", "measure"):
            text = (ROOT / "core" / f"{name}.py").read_text(encoding="utf-8")
            for forbidden in ("move_to_trash", "empty_trash", "rmtree", "os.remove", "os.unlink"):
                self.assertNotIn(forbidden, text, name)


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.plist = Path(self.temp.name, "LaunchAgents", "vigia.plist")
        self.app = "/Applications/HollyOptimizer.app/Contents/MacOS/HollyOptimizer"
        self.commands = []
        self.result = (0, "", "")

        def run(command, timeout=30, env=None):
            self.commands.append(command[1])
            return self.result if command[1] == "bootstrap" else (0, "", "")

        for name, value in (
            ("_plist_path", lambda: str(self.plist)), ("_executable", lambda: self.app),
            ("run_command", run), ("RETRY_SECONDS", 0), ("_blocked_by_user", lambda: False),
        ):
            patcher = mock.patch.object(watch_agent, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_enable_schedules_the_app_every_hour(self):
        self.assertTrue(watch_agent.enable()[0])
        content = plistlib.loads(self.plist.read_bytes())
        self.assertEqual(content["ProgramArguments"], [self.app, "--vigia"])
        self.assertEqual(content["StartInterval"], 3600)
        self.assertTrue(content["RunAtLoad"] and content["LowPriorityIO"])
        self.assertEqual(content["ProcessType"], "Background")
        self.assertEqual(content["AssociatedBundleIdentifiers"],
                         "com.thiagoalbuquerque.hollyoptimizer")
        self.assertTrue(watch_agent.status()["enabled"])

    def test_refuses_outside_the_applications_folder(self):
        for path in ("/Users/x/Downloads/HollyOptimizer.app/Contents/MacOS/HollyOptimizer",
                     "/private/var/folders/x/AppTranslocation/HollyOptimizer.app/Contents/MacOS/H",
                     ""):
            self.app = path
            ok, message = watch_agent.enable()
            self.assertFalse(ok)
            self.assertIn("Aplicativos", message)
            self.assertFalse(watch_agent.status()["supported"])
        self.assertFalse(self.plist.exists())

    def test_failure_leaves_nothing_behind(self):
        self.result = (5, "", "Bootstrap failed")
        self.assertFalse(watch_agent.enable()[0])
        self.assertFalse(self.plist.exists())

    def test_blocked_in_system_settings_is_not_shown_as_on(self):
        watch_agent.enable()
        with mock.patch.object(watch_agent, "_blocked_by_user", return_value=True):
            status = watch_agent.status()
        self.assertTrue(status["enabled"] and status["blocked"])

    def test_failed_refresh_keeps_the_schedule_for_the_next_opening(self):
        watch_agent.enable()
        self.app = os.path.expanduser("~/Applications/HollyOptimizer.app/Contents/MacOS/HollyOptimizer")
        self.result = (5, "", "Bootstrap failed")
        self.commands.clear()
        watch_agent.refresh()
        self.assertTrue(self.plist.exists())
        self.assertEqual(self.commands.count("bootstrap"), 2)

    def test_disable_removes_the_schedule(self):
        watch_agent.enable()
        self.assertTrue(watch_agent.disable()[0])
        self.assertFalse(self.plist.exists())
        self.assertEqual(self.commands[-1], "bootout")
        self.assertFalse(watch_agent.status()["enabled"])

    def test_refresh_follows_an_app_that_moved(self):
        watch_agent.refresh()
        self.assertFalse(self.plist.exists())
        watch_agent.enable()
        count = len(self.commands)
        watch_agent.refresh()
        self.assertEqual(len(self.commands), count)
        self.app = os.path.expanduser("~/Applications/HollyOptimizer.app/Contents/MacOS/HollyOptimizer")
        watch_agent.refresh()
        self.assertEqual(
            plistlib.loads(self.plist.read_bytes())["ProgramArguments"][0], self.app
        )


class NotifyTests(unittest.TestCase):
    def test_outside_the_app_bundle_nothing_is_sent(self):
        self.assertEqual(notify.status(), "unavailable")
        self.assertFalse(notify.send("t", "b"))
        self.assertEqual(notify.request_permission(), "unavailable")

    def test_click_handler_is_registered_and_answers(self):
        center = mock.Mock()
        with mock.patch.object(notify, "_center", return_value=center):
            notify.handle_clicks()
            notify.handle_clicks()
        first, second = (call.args[0] for call in center.setDelegate_.call_args_list)
        self.assertIs(first, second)
        self.assertTrue(first.respondsToSelector_(
            "userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:"
        ))


class StateFileTests(unittest.TestCase):
    def test_new_state_is_plain_json(self):
        state = watch_rules.new_state(T0)
        self.assertEqual(json.loads(json.dumps(state)), state)


if __name__ == "__main__":
    unittest.main()
