import contextlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from core import (
    brew_guard,
    dependencies,
    history,
    junk,
    measure,
    reveal,
    simulators,
    space_map,
    utils,
)

DOWNLOADS = os.path.expanduser("~/Downloads")


def idle_snapshot(**overrides):
    base = {
        "apps": [], "app_names": set(), "bundle_ids": set(), "bundle_tails": set(),
        "executables": set(), "commands": [],
    }
    base.update(overrides)
    return base


MB = 1024 ** 2


def clone(source, target):
    """Cópia do APFS, que divide os blocos com o original."""
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["/bin/cp", "-c", str(source), str(target)], check=True)


def original(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(os.urandom(MB))
    os.sync()
    return path


class CloneTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_copies_that_share_blocks_count_once_and_free_once(self):
        source = original(self.root / "a")
        for index in range(5):
            clone(source, self.root / "x" / str(index))
        result = measure.measure_tree(str(self.root))
        self.assertEqual(result.bytes, MB)
        self.assertEqual(result.freeable, MB)
        self.assertEqual(result.files, 6)

    def test_copies_of_a_file_kept_elsewhere_free_nothing(self):
        source = original(self.root / "original" / "a")
        for index in range(5):
            clone(source, self.root / "copias" / str(index))
        result = measure.measure_tree(str(self.root / "copias"))
        self.assertEqual((result.bytes, result.freeable), (MB, 0))

    def test_file_changed_after_the_copy_frees_only_what_is_its_own(self):
        source = original(self.root / "original" / "a")
        copy = self.root / "copias" / "b"
        clone(source, copy)
        with open(copy, "r+b") as handle:
            handle.write(b"x")
            os.fsync(handle.fileno())
        result = measure.measure_tree(str(copy.parent))
        self.assertGreater(result.freeable, 0)
        self.assertLess(result.freeable, MB // 4)

    def test_hard_link_kept_elsewhere_frees_nothing(self):
        source = original(self.root / "original" / "a")
        (self.root / "outra").mkdir()
        os.link(source, self.root / "outra" / "a")
        self.assertEqual(measure.measure_tree(str(self.root / "outra")).freeable, 0)
        self.assertEqual(measure.measure_tree(str(self.root)).freeable, MB)

    def test_map_never_counts_the_same_blocks_in_two_items(self):
        source = original(self.root / "um" / "a")
        clone(source, self.root / "dois" / "a")
        clone(source, self.root / "tres" / "a")
        items = [
            space_map.Item("juntos", "Juntos", "app",
                           (str(self.root / "um"), str(self.root / "dois"))),
            space_map.Item("tres", "Três", "other", (str(self.root / "tres"),)),
        ]
        measured = space_map.measure_items(items)
        self.assertEqual(sum(part.bytes for part in measured.values()), MB)
        self.assertEqual([part.freeable for part in measured.values()], [0, 0])
        together = space_map.Item("todos", "Todos", "app", items[0].roots + items[1].roots)
        self.assertEqual(space_map.measure_items([together])["todos"].freeable, MB)

    def test_ordinary_file_is_not_a_clone(self):
        self.assertIsNone(measure.clone_info(str(original(self.root / "a"))))
        self.assertIsNone(measure.clone_info(str(self.root / "ausente")))


def scan_single(target):
    with mock.patch.dict(junk.JUNK_TARGETS, {"t": target}, clear=True), mock.patch.object(
        junk.usage_detector, "get_snapshot", return_value=idle_snapshot()
    ):
        return junk.scan_junk()["t"]


class MeasureTests(unittest.TestCase):
    def test_counts_allocated_blocks_and_hard_links_once(self):
        with tempfile.TemporaryDirectory() as temp:
            first = Path(temp, "a.bin")
            first.write_bytes(b"x" * 100_000)
            os.link(first, Path(temp, "b.bin"))
            result = measure.measure_tree(temp)
            self.assertEqual(result.bytes, first.stat().st_blocks * 512)
            self.assertEqual(result.files, 1)
            self.assertTrue(result.complete)

    def test_skips_requested_folders_and_never_follows_links(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            Path(outside, "big.bin").write_bytes(b"x" * 500_000)
            Path(temp, "skip").mkdir()
            Path(temp, "skip", "s.bin").write_bytes(b"x" * 500_000)
            Path(temp, "link").symlink_to(outside)
            result = measure.measure_tree(temp, skip={str(Path(temp, "skip"))})
            self.assertLess(result.bytes, 100_000)

    def test_cloud_only_folder_is_not_entered(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "cloud").mkdir()
            Path(temp, "cloud", "f.bin").write_bytes(b"x" * 100_000)
            with mock.patch.object(measure, "_is_dataless", side_effect=lambda info: True):
                self.assertEqual(measure.measure_tree(temp).files, 0)

    def test_only_local_folders_of_the_same_volume_are_entered(self):
        # ~/Library/Developer/CoreDevice/DeviceFS mounts a connected iPhone.
        local = SimpleNamespace(st_dev=1, st_flags=0)
        self.assertTrue(measure.is_local_folder(local, 1))
        self.assertFalse(measure.is_local_folder(local, 2))
        cloud = SimpleNamespace(st_dev=1, st_flags=measure.SF_DATALESS)
        self.assertFalse(measure.is_local_folder(cloud, 1))

    def test_cloud_only_starting_folder_is_not_entered(self):
        with tempfile.TemporaryDirectory() as temp:
            make(Path(temp, "f"))
            with mock.patch.object(measure, "_is_dataless", return_value=True):
                self.assertEqual(measure.measure_tree(temp), measure.Measurement())

    def test_denied_folder_is_counted_and_stop_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            locked = Path(temp, "locked")
            locked.mkdir()
            locked.chmod(0)
            try:
                self.assertEqual(measure.measure_tree(temp).denied, 1)
            finally:
                locked.chmod(0o700)
            self.assertFalse(measure.measure_tree(temp, should_stop=lambda: True).complete)


class NothingHiddenTests(unittest.TestCase):
    def _target(self, root):
        return {"name": "T", "description": "", "roots": [str(root)], "cleanable": True}

    def test_folder_with_app_inside_shows_size_and_reason(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            payload = Path(temp, "delta", "Jogo.app")
            payload.mkdir(parents=True)
            (payload / "bin").write_bytes(b"x" * 300_000)
            result = scan_single(self._target(temp))
            self.assertEqual(result["size_bytes"], 0)
            self.assertEqual(len(result["skipped_items"]), 1)
            item = result["skipped_items"][0]
            self.assertEqual(item["name"], "delta")
            self.assertEqual(item["reason_code"], "app")
            self.assertTrue(item["size_known"])
            self.assertGreaterEqual(item["size_bytes"], 300_000)
            self.assertGreaterEqual(result["skipped_bytes"], 300_000)

    def test_internal_link_is_reported_as_link(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            Path(temp, "c").mkdir()
            Path(temp, "c", "l").symlink_to("/tmp")
            item = scan_single(self._target(temp))["skipped_items"][0]
            self.assertEqual(item["reason_code"], "link")

    def test_unreadable_item_is_unknown_and_never_zero(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            locked = Path(temp, "locked")
            locked.mkdir()
            locked.chmod(0)
            try:
                item = scan_single(self._target(temp))["skipped_items"][0]
            finally:
                locked.chmod(0o700)
            self.assertFalse(item["size_known"])
            self.assertEqual(item["size_human"], "tamanho desconhecido")
            self.assertEqual(item["reason_code"], "denied")

    def test_items_come_largest_first(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            for name, size in (("small", 10_000), ("large", 400_000)):
                app = Path(temp, name, "X.app")
                app.mkdir(parents=True)
                (app / "f").write_bytes(b"x" * size)
            names = [item["name"] for item in scan_single(self._target(temp))["skipped_items"]]
            self.assertEqual(names, ["large", "small"])


class RevealTests(unittest.TestCase):
    def test_only_listed_paths_can_be_revealed(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(
            reveal, "run_command", return_value=(0, "", "")
        ) as runner:
            self.assertFalse(reveal.reveal(temp)[0])
            runner.assert_not_called()
            reveal.register([temp])
            self.assertTrue(reveal.reveal(temp)[0])
            self.assertEqual(runner.call_args.args[0], ["/usr/bin/open", "-R", temp])


class RefusalReasonTests(unittest.TestCase):
    def test_reason_is_empty_when_accepted(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            self.assertEqual(utils.scan_refusal_reason(temp, require_user_owned=True), "")


def make(path, size=100_000):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path.stat().st_blocks * 512


class SpaceMapTests(unittest.TestCase):
    APPS = [{"name": "Claude", "bundle_id": "com.anthropic.claudefordesktop"}]

    def _measure(self, home, system_roots=()):
        items = space_map.build_items(home, system_roots, self.APPS)
        return {item.id: item for item in items}, space_map.measure_items(items)

    def test_every_byte_belongs_to_a_single_item(self):
        with tempfile.TemporaryDirectory() as home:
            library = Path(home, "Library")
            core = library / "Containers/com.apple.CoreDevice.CoreDeviceService/Data/Library/Caches"
            sizes = [
                make(core / "AppInstallationBinaryDeltas/app/f"),
                make(core / "outro/f"),
                make(Path(home, "Documents/d.txt")),
                make(Path(home, ".Trash/t")),
                make(Path(home, ".oculta/f")),
                make(Path(home, "solto.txt")),
                make(library / "Developer/CoreSimulator/Devices/1/f"),
                make(library / "Developer/outro/f"),
                make(library / "Caches/arquivo-solto"),
            ]
            items, measured = self._measure(home)
            self.assertEqual(sum(m.bytes for m in measured.values()), sum(sizes))
            self.assertEqual(measured["ios_install_cache"].bytes, sizes[0])
            self.assertEqual(items["ios_install_cache"].group, "category")
            self.assertEqual(measured["personal:documents"].bytes, sizes[2])
            self.assertEqual(measured["trash"].bytes, sizes[3])

    def test_app_folder_that_is_a_category_is_not_counted_twice(self):
        with tempfile.TemporaryDirectory() as home:
            library = Path(home, "Library")
            total = make(library / "Containers/com.docker.docker/Data/d") + make(
                library / "Caches/Homebrew/h"
            )
            items, measured = self._measure(home)
            self.assertEqual(sum(m.bytes for m in measured.values()), total)
            self.assertNotIn("app:com.docker.docker", items)
            self.assertNotIn("app:homebrew", items)

    def test_folders_of_the_same_app_are_added_under_its_name(self):
        with tempfile.TemporaryDirectory() as home:
            library = Path(home, "Library")
            total = (
                make(library / "Application Support/Claude/a")
                + make(library / "Caches/com.anthropic.claudefordesktop.ShipIt/b")
                + make(library / "Containers/com.anthropic.claudefordesktop/c")
                + make(library / "Group Containers/ABCDE12345.com.anthropic.claudefordesktop/d")
            )
            items, measured = self._measure(home)
            key = "app:com.anthropic.claudefordesktop"
            self.assertEqual(items[key].name, "Claude")
            self.assertEqual(measured[key].bytes, total)

    def test_interrupted_item_is_not_reported(self):
        with tempfile.TemporaryDirectory() as home:
            make(Path(home, "Documents/a"))
            items = space_map.build_items(home, (), [])
            self.assertEqual(space_map.measure_items(items, should_stop=lambda: True), {})

    def test_resources_downloaded_by_macos_have_a_name(self):
        items = space_map.build_items("/nao-existe", space_map.SYSTEM_ROOTS, [])
        names = {item.roots[0]: item.name for item in items if item.roots}
        self.assertEqual(names["/System/Volumes/Data/System"], "Recursos baixados pelo macOS")

    def test_unidentified_space_is_never_negative(self):
        self.assertEqual(space_map.unidentified_bytes(100, 10, 200), 0)
        self.assertEqual(space_map.unidentified_bytes(100, 10, 60), 30)

    def test_scan_reports_top_items_and_persists(self):
        with tempfile.TemporaryDirectory() as temp:
            measured = {
                "big": measure.Measurement(3 * 1024 ** 3, 5, 0, True, 1024 ** 3),
                "small": measure.Measurement(10, 1, 2, True),
            }
            items = [
                space_map.Item("big", "Grande", "app", ("/a",)),
                space_map.Item("small", "Pequeno", "other", ("/b",)),
            ]
            with mock.patch.object(space_map, "data_dir", return_value=temp), \
                 mock.patch.object(space_map, "build_items", return_value=items), \
                 mock.patch.object(space_map, "measure_items", return_value=measured), \
                 mock.patch.object(space_map, "installed_apps", return_value=[]), \
                 mock.patch.object(space_map, "system_volumes_bytes", return_value=1024 ** 3), \
                 mock.patch.object(space_map, "get_disk_usage",
                                   return_value={"total_bytes": 10 * 1024 ** 3, "free_bytes": 5 * 1024 ** 3}):
                result = space_map.scan_space()
                stored = space_map.load_space_map()
            self.assertEqual([item["id"] for item in result["items"]], ["big"])
            self.assertEqual(result["items"][0]["freeable_human"], "1.00 GB")
            self.assertEqual(result["denied"], 2)
            self.assertEqual(result["used_bytes"], 5 * 1024 ** 3)
            self.assertEqual(result["unidentified_bytes"], 1024 ** 3 - 10)
            self.assertEqual(stored["ts"], result["ts"])

    def test_module_cannot_delete_anything(self):
        source = Path(space_map.__file__).read_text(encoding="utf-8")
        for forbidden in ("move_to_trash", "os.remove", "unlink", "rmtree", "clean_target"):
            self.assertNotIn(forbidden, source)


class XcodeCleanupTests(unittest.TestCase):
    """The gate exception must cover two exact folders and nothing else."""

    @contextlib.contextmanager
    def _root(self, key="ios_install_cache"):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            root = Path(temp, "Exact")
            root.mkdir()
            utils.clear_path_caches()
            target = dict(junk.JUNK_TARGETS[key], roots=[str(root)])
            with mock.patch.object(utils, "PACKAGE_TOLERANT_ROOTS", (str(root),)), \
                 mock.patch.dict(junk.JUNK_TARGETS, {key: target}, clear=True):
                yield root

    def _app(self, folder, size=200_000):
        make(folder / "Jogo.app" / "bin", size)
        (folder / "Jogo.app" / "atalho").symlink_to("/System/Library")

    def test_real_roots_are_the_two_exact_folders(self):
        self.assertEqual(
            utils.PACKAGE_TOLERANT_ROOTS, (utils.INSTALL_CACHE_ROOT, utils.DEVICE_SUPPORT_ROOT)
        )
        for key, root in (
            ("ios_install_cache", utils.INSTALL_CACHE_ROOT),
            ("xcode_device_support", utils.DEVICE_SUPPORT_ROOT),
        ):
            self.assertEqual(junk.JUNK_TARGETS[key]["roots"], [root])
            self.assertTrue(utils.is_package_tolerant_item(os.path.join(root, "x")))
            self.assertFalse(utils.is_package_tolerant_item(root))
            self.assertFalse(utils.is_package_tolerant_item(os.path.join(root, "x", "y")))
            self.assertFalse(utils.is_package_tolerant_item(root + "2/x"))
            self.assertTrue(utils.is_safe_to_delete(os.path.join(root, "x")))
            self.assertFalse(utils.is_safe_to_delete(root))

    def test_item_with_app_and_internal_link_moves_whole(self):
        with self._root() as root, mock.patch.object(
            junk.usage_detector, "get_snapshot", return_value=idle_snapshot()
        ):
            self._app(root / "com.exemplo.jogo")
            self._app(root / "Outro.app")
            result = junk.scan_junk()["ios_install_cache"]
            self.assertEqual(result["skipped_items"], [])
            self.assertGreaterEqual(result["size_bytes"], 400_000)
            self.assertLess(result["size_bytes"], 500_000)
            self.assertTrue(result["manual_only"])
            with mock.patch.object(junk, "move_to_trash", return_value=(True, "ok")) as trash:
                cleaned = junk.clean_target("ios_install_cache")
            self.assertEqual(cleaned["moved"], 2)
            self.assertEqual(
                {os.path.basename(call.args[0]) for call in trash.call_args_list},
                {"com.exemplo.jogo", "Outro.app"},
            )

    def test_same_content_elsewhere_is_still_refused(self):
        with self._root() as root:
            sibling = root.parent / "Exact2" / "com.exemplo.jogo"
            self._app(sibling)
            with self.assertRaises(utils.UnsafeItemError):
                utils.measure_and_validate_tree(str(sibling))
            nested = root / "item" / "sub"
            self._app(nested)
            with self.assertRaises(utils.UnsafeItemError):
                utils.measure_and_validate_tree(str(nested))

    def test_linked_item_foreign_owner_and_cloud_stay_blocked(self):
        with self._root() as root:
            outside = root.parent / "fora"
            self._app(outside)
            (root / "atalho").symlink_to(outside)
            self.assertFalse(utils.is_safe_to_delete(str(root / "atalho")))
            self._app(root / "item")
            with mock.patch.object(utils, "is_cloud_managed_path",
                                   side_effect=lambda path: path.endswith("bin")):
                with self.assertRaises(utils.UnsafeItemError) as caught:
                    utils.measure_and_validate_tree(str(root / "item"))
            self.assertEqual(caught.exception.reason, "cloud")
            with mock.patch.object(utils.os, "getuid", return_value=-1):
                with self.assertRaises(utils.UnsafeItemError) as caught:
                    utils.measure_and_validate_tree(str(root / "item"))
            self.assertEqual(caught.exception.reason, "other_user")

    def test_blocked_while_xcode_tools_run_and_rechecked(self):
        for running in (
            {"app_names": {"xcode"}}, {"executables": {"xcodebuild"}}, {"executables": {"devicectl"}},
        ):
            for key in ("ios_install_cache", "xcode_device_support"):
                with self.subTest(running=running, key=key), self._root(key) as root:
                    self._app(root / "item")
                    with mock.patch.object(junk.usage_detector, "get_snapshot",
                                           return_value=idle_snapshot(**running)):
                        self.assertTrue(junk.scan_junk()[key]["blocked"])
                    with mock.patch.object(junk.usage_detector, "get_snapshot",
                                           return_value=idle_snapshot()):
                        self.assertFalse(junk.scan_junk()[key]["blocked"])
                    with mock.patch.object(junk.usage_detector, "get_snapshot",
                                           return_value=idle_snapshot(**running)), \
                         mock.patch.object(junk, "move_to_trash") as trash:
                        self.assertEqual(junk.clean_target(key)["failed"], 1)
                    trash.assert_not_called()

    def test_map_and_junk_agree_on_folders(self):
        for key, (_, roots) in space_map.CATEGORIES.items():
            self.assertEqual(list(roots), junk.JUNK_TARGETS[key]["roots"], key)


class InventoryAdviceTests(unittest.TestCase):
    def _scan(self, root, minimum):
        target = dict(junk.JUNK_TARGETS["google_drive_uploads"], roots=[str(root)])
        target["advice_min_bytes"] = minimum
        return scan_single(target)

    def test_drive_uploads_are_measured_and_explained_but_never_cleaned(self):
        target = junk.JUNK_TARGETS["google_drive_uploads"]
        self.assertFalse(target["cleanable"])
        self.assertEqual(target["advice_min_bytes"], 5 * 1024 ** 3)
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            make(Path(temp, "f"))
            self.assertIn("Não apague pelo Finder", self._scan(temp, 10)["advice"])
            self.assertEqual(self._scan(temp, 10 ** 9)["advice"], "")

    def test_drive_copies_that_occupy_nothing_do_not_ask_for_attention(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            source = original(Path(temp, "original", "a"))
            for index in range(8):
                clone(source, Path(temp, "push_temp", str(index)))
            result = self._scan(Path(temp, "push_temp"), 2 * MB)
            self.assertEqual((result["size_bytes"], result["advice"]), (0, ""))

    def test_folder_blocked_by_macos_is_unknown_not_zero(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            Path(temp, "in").mkdir()
            os.chmod(temp, 0)
            try:
                result = self._scan(temp + "/*/push_temp", 10)
            finally:
                os.chmod(temp, 0o700)
            self.assertFalse(result["size_known"])
            self.assertEqual(result["size_human"], "tamanho desconhecido")

    def test_app_container_blocked_by_macos_is_unknown_not_zero(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            locked = Path(temp, "com.exemplo.app")
            locked.mkdir()
            locked.chmod(0)
            try:
                result = self._scan(temp + "/*/Data/Library/Caches", 10)
            finally:
                locked.chmod(0o700)
            self.assertFalse(result["size_known"])
            self.assertTrue(self._scan(temp + "/*/Data/Library/Caches", 10)["size_known"])

    def test_partly_blocked_category_says_at_least(self):
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as temp:
            make(Path(temp, "aberto/Data/Library/Caches/f"), 1000)
            locked = Path(temp, "fechado")
            locked.mkdir()
            locked.chmod(0)
            try:
                result = self._scan(temp + "/*/Data/Library/Caches", 10 ** 9)
            finally:
                locked.chmod(0o700)
            self.assertEqual(result["size_human"], "ao menos 1000.00 B")

    def test_category_seen_for_the_first_time_is_not_growth(self):
        old = {"categories": {"a": {"size_bytes": 1}}}
        new = {"categories": {"a": {"size_bytes": 3}, "b": {"size_bytes": 50}}}
        self.assertEqual([item["key"] for item in history._growth([old, new])], ["a"])


class SimulatorTests(unittest.TestCase):
    IDLE = '{"devices": {"iOS": [{"state": "Shutdown"}]}}'

    def _run(self, *, snapshot=None, listing=(0, IDLE, ""), erase=(0, "", "")):
        def runner(command, timeout=120, env=None):
            return listing if "list" in command else erase

        sizes = iter([measure.Measurement(12_000, 3, 0, True), measure.Measurement(2_000, 1, 0, True)])
        with mock.patch.object(simulators, "run_command", side_effect=runner) as run, \
             mock.patch.object(simulators.usage, "get_snapshot", return_value=snapshot or idle_snapshot()), \
             mock.patch.object(simulators, "measure_tree", side_effect=lambda *a, **k: next(sizes)), \
             mock.patch.object(simulators.history, "record_permanent") as record:
            result = simulators.erase_all()
        erased = [call for call in run.call_args_list if "erase" in call.args[0]]
        return result, erased, record

    def test_refuses_while_open_booted_or_without_simctl(self):
        for case in (
            {"snapshot": idle_snapshot(app_names={"simulator"})},
            {"snapshot": idle_snapshot(app_names={"xcode"})},
            {"listing": (0, '{"devices": {"iOS": [{"state": "Booted"}]}}', "")},
            {"listing": (72, "", "unable to find utility simctl")},
            {"listing": (0, "não é json", "")},
        ):
            with self.subTest(case=case):
                result, erased, record = self._run(**case)
                self.assertFalse(result["success"])
                self.assertTrue(result["message"])
                self.assertEqual(erased, [])
                record.assert_not_called()

    def test_success_records_space_before_and_after(self):
        result, erased, record = self._run()
        self.assertTrue(result["success"])
        self.assertEqual(result["freed_bytes"], 10_000)
        self.assertEqual(erased[0].args[0], ["/usr/bin/xcrun", "simctl", "erase", "all"])
        self.assertEqual(record.call_args.kwargs["before_bytes"], 12_000)
        self.assertEqual(record.call_args.kwargs["after_bytes"], 2_000)

    def test_permanent_entry_is_listed_and_cannot_be_restored(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(
            history, "data_dir", return_value=temp
        ):
            history.record_permanent(
                feature="simulators", label="Dados dos simuladores", before_bytes=50, after_bytes=20
            )
            report = history.list_history()
            entry = report["batches"][0]["items"][0]
            self.assertEqual(entry["status"], "permanent")
            self.assertEqual(entry["size_bytes"], 30)
            self.assertEqual(report["totals"]["moved_bytes"], 0)
            self.assertFalse(history.restore_move(entry["id"])[0])


class HomebrewGuardTests(unittest.TestCase):
    KEG = "/opt/homebrew/Cellar/python@3.14/3.14.7"

    def _env(self, home, name, *, keg=None, link=True):
        """Virtual environment whose interpreter lives in a fake Cellar."""
        folder = Path(home, name)
        (folder / "bin").mkdir(parents=True)
        cellar = Path(home, "Cellar", *(keg or "python@3.14/3.14.7").split("/"), "bin")
        (folder / "pyvenv.cfg").write_text(f"home = {cellar}\nversion = 3.14.7\n", encoding="utf-8")
        if link:
            cellar.mkdir(parents=True, exist_ok=True)
            (cellar / "python3").write_text("", encoding="utf-8")
        (folder / "bin" / "python3").symlink_to(cellar / "python3")
        return str(folder)

    def test_finds_environments_even_with_a_broken_interpreter_link(self):
        with tempfile.TemporaryDirectory() as home:
            good = self._env(home, ".unsloth/studio")
            broken = self._env(home, "projeto/.venv", keg="python@3.13/3.13.1", link=False)
            self._env(home, "Library/CloudStorage/GoogleDrive/x")
            envs, complete = brew_guard.find_python_envs(home)
            self.assertTrue(complete)
            self.assertEqual(
                {env["path"]: env["keg"] for env in envs},
                {good: ("python@3.14", "3.14.7"), broken: ("python@3.13", "3.13.1")},
            )
            self.assertFalse(brew_guard.find_python_envs(home, timeout=0)[1])

    def test_unreadable_folder_makes_the_search_incomplete(self):
        with tempfile.TemporaryDirectory() as home:
            locked = Path(home, "Documents")
            locked.mkdir()
            locked.chmod(0)
            try:
                self.assertEqual(brew_guard.find_python_envs(home), ([], False))
            finally:
                locked.chmod(0o700)

    def test_formula_from_a_tap_is_protected_by_its_short_name(self):
        env = {"path": "/u/.venv", "keg": ("python@3.12", "3.12.1")}
        orphan = [("acme/tap/python@3.12", None)]
        self.assertEqual(
            brew_guard.protected_formulae(orphan, [env], True), {"python@3.12": ["/u/.venv"]}
        )
        self.assertEqual(brew_guard.protected_formulae(orphan, [], False), {"python@3.12": []})

    def test_search_uses_the_local_folder_rule(self):
        with tempfile.TemporaryDirectory() as home:
            self._env(home, "projeto/.venv")
            with mock.patch.object(brew_guard, "is_local_folder", return_value=False):
                self.assertEqual(brew_guard.find_python_envs(home), ([], True))

    def test_parses_kegs_and_orphans_from_the_dry_run(self):
        output = (
            f"Would remove: {self.KEG} (4,360 files, 85.6MB)\n"
            "Would remove: /Users/x/Library/Caches/Homebrew/a.tar.gz (1MB)\n"
            "Warning: algo\n==> Would autoremove 1 unneeded formula:\nicu4c@78\n"
        )
        self.assertEqual(brew_guard.parse_kegs(output), [("python@3.14", "3.14.7")])
        self.assertEqual(
            brew_guard.parse_orphans("Warning: x\n  /opt/a.rb:15\n\n==> Would autoremove 2 unneeded formulae:\nicu4c@78\npython@3.12\n"),
            ["icu4c@78", "python@3.12"],
        )

    def test_only_the_version_in_use_is_protected(self):
        env = {"path": "/u/.unsloth", "keg": ("python@3.14", "3.14.7")}
        protected = brew_guard.protected_formulae
        self.assertEqual(protected([("python@3.14", "3.14.7")], [env], True), {"python@3.14": ["/u/.unsloth"]})
        self.assertEqual(protected([("python@3.14", "3.14.6")], [env], True), {})
        self.assertEqual(protected([("python@3.14", None)], [env], True), {"python@3.14": ["/u/.unsloth"]})
        self.assertEqual(
            protected([("python@3.12", "3.12.1"), ("wget", "1")], [], False), {"python@3.12": []}
        )

    def _clean(self, *, envs, complete=True, honours_env=True, orphans="python@3.14", **action):
        def runner(command, timeout=120, env=None):
            env = env if honours_env and env else {}
            if "--dry-run" not in command:
                return 0, "", ""
            lines = []
            if command[1] == "cleanup" and "python@3.14" not in env.get("HOMEBREW_NO_CLEANUP_FORMULAE", ""):
                lines.append(f"Would remove: {self.KEG} (4,360 files, 85.6MB)")
            if command[1] == "autoremove" or "HOMEBREW_NO_AUTOREMOVE" not in env:
                lines += ["==> Would autoremove 1 unneeded formula:", orphans]
            return 0, "\n".join(lines), ""

        with mock.patch.object(dependencies, "_find_manager_executable", return_value="/b/brew"), \
             mock.patch.object(dependencies, "run_command", side_effect=runner) as run, \
             mock.patch.object(brew_guard, "find_python_envs", return_value=(envs, complete)):
            logs = dependencies.clean_homebrew(**action)
        return "\n".join(logs), [c for c in run.call_args_list if "--dry-run" not in c.args[0]]

    def test_cleanup_preserves_versions_in_use_and_never_removes_orphans(self):
        env = {"path": "/u/.unsloth", "keg": ("python@3.14", "3.14.7")}
        logs, calls = self._clean(envs=[env], clean_cache=True)
        self.assertEqual(calls[0].args[0], ["/b/brew", "cleanup", "-s"])
        self.assertEqual(calls[0].kwargs["env"]["HOMEBREW_NO_CLEANUP_FORMULAE"], "python@3.14")
        self.assertEqual(calls[0].kwargs["env"]["HOMEBREW_NO_AUTOREMOVE"], "1")
        self.assertIn("/u/.unsloth", logs)

    def test_orphan_in_use_blocks_autoremove(self):
        env = {"path": "/u/.unsloth", "keg": ("python@3.14", "3.14.7")}
        logs, calls = self._clean(envs=[env], clean_orphans=True)
        self.assertEqual(calls, [])
        self.assertIn("/u/.unsloth", logs)
        logs, calls = self._clean(envs=[], complete=False, clean_orphans=True)
        self.assertEqual(calls, [])
        logs, calls = self._clean(envs=[], clean_orphans=True)
        self.assertEqual(calls[0].args[0], ["/b/brew", "autoremove"])

    def test_nothing_runs_when_homebrew_ignores_the_protection(self):
        # A brew.env file can override the variables the app passes.
        env = {"path": "/u/.unsloth", "keg": ("python@3.14", "3.14.7")}
        logs, calls = self._clean(envs=[env], honours_env=False, clean_cache=True)
        self.assertEqual(calls, [])
        self.assertIn("nada foi removido", logs)

    def test_unreadable_orphan_list_changes_nothing(self):
        logs, calls = self._clean(envs=[], orphans="formato: inesperado", clean_orphans=True)
        self.assertEqual(calls, [])
        self.assertIn("nada foi removido", logs)

    def test_removing_one_package_never_removes_orphans(self):
        with mock.patch.object(dependencies, "_find_manager_executable", return_value="/b/brew"), \
             mock.patch.dict(dependencies._LAST_PACKAGES,
                             {"brew": {"path": "/b/brew", "removable": {"wget": "wget"}}}), \
             mock.patch.object(dependencies, "run_command", return_value=(0, "", "")) as run:
            self.assertTrue(dependencies.remove_dependency("brew", "wget")["success"])
        self.assertEqual(run.call_args.kwargs["env"], {"HOMEBREW_NO_AUTOREMOVE": "1"})

    def test_failed_preview_changes_nothing(self):
        with mock.patch.object(dependencies, "_find_manager_executable", return_value="/b/brew"), \
             mock.patch.object(brew_guard, "find_python_envs", return_value=([], True)), \
             mock.patch.object(dependencies, "run_command", return_value=(1, "", "erro")) as run:
            dependencies.clean_homebrew(clean_orphans=True, clean_cache=True)
        self.assertTrue(all("--dry-run" in call.args[0] for call in run.call_args_list))


if __name__ == "__main__":
    unittest.main()
