"""Offline release evidence controls. Run with the locked development venv."""

from pathlib import Path
import base64
import hashlib
import io
import tarfile
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release_evidence as release
import native_links
import native_advisories
import picklescan_notices as companion

sys.path.insert(0, str(Path(__file__).resolve().parent))
import publisher_cli as publisher
import native_images

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import host


def record(archive, corrupt=False):
    rows = []
    for member in archive.namelist():
        data = archive.read(member)
        digest = (
            base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        )
        rows.append(f"{member},sha256={digest},{len(data)}\n")
    path = "toy-1.dist-info/RECORD"
    if corrupt:
        rows[0] = rows[0].replace("sha256=", "sha256=incorrect")
    archive.writestr(path, "".join(rows) + path + ",,\n")


class EvidenceTests(unittest.TestCase):
    def test_trial_inventory_and_payload_must_form_a_reviewed_pair(self):
        raw = b"reference inventory"
        reference = hashlib.sha256(raw).hexdigest()
        pairs = {reference: "current", "other": "previous"}
        with patch.object(native_images, "TRIAL_PAYLOADS", pairs), patch.object(
            native_images, "trial_payload", return_value="previous"
        ) as payload:
            with self.assertRaisesRegex(ValueError, "mismatched"):
                native_images.compare_trial(None, {}, raw, False)
            payload.assert_called_once_with(None)

    def test_trial_payload_rejects_relabelled_or_extra_files(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            package = root / "mavris"
            package.mkdir()
            member = package / "host.py"
            member.write_bytes(b"# inert")
            metadata = root / "mavris-1.dist-info/METADATA"
            metadata.parent.mkdir()
            metadata.write_bytes(b"Version: 1")
            original = native_images.trial_payload(root)
            for path in (member, metadata):
                raw = path.read_bytes()
                path.write_bytes(raw + b"!")
                self.assertNotEqual(native_images.trial_payload(root), original)
                path.write_bytes(raw)
            extra = package / "extra.py"
            extra.write_bytes(b"")
            self.assertNotEqual(native_images.trial_payload(root), original)
            extra.unlink()
            self.assertEqual(native_images.trial_payload(root), original)
            extra.symlink_to(member)
            with self.assertRaisesRegex(ValueError, "linked trial member"):
                native_images.trial_payload(root)
            extra.unlink()
            other = root / "mavris-2.dist-info"
            other.mkdir()
            (other / "METADATA").write_bytes(metadata.read_bytes())
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                native_images.trial_payload(root)

    def test_native_notice_set_requires_exact_installer_coverage(self):
        system = "darwin"
        inventory = {
            "notices": {"LICENSE": "inside"},
            "native_notices": {
                name: {
                    "supplemental_notice_sha256": checksum,
                    "notice_sha256": "inside",
                }
                for checksum, name in (
                    release.setup.COMMON_NOTICES
                    | release.setup.PLATFORM_NOTICES[system]
                ).items()
            },
        }
        rows = {"example": inventory}
        release.verify_installer_notices(system, rows)
        with self.assertRaisesRegex(RuntimeError, "notice inventory"):
            release.verify_installer_notices("linux", rows)
        inventory["native_notices"]["new"] = {"notice_sha256": "0" * 64}
        with self.assertRaisesRegex(RuntimeError, "notice inventory"):
            release.verify_installer_notices(system, rows)

    def test_native_yara_runtime_matches_locked_release_inventory(self):
        self.assertEqual(set(host.RUNTIME_LOCKS), set(host.YARA_NATIVE))
        for system, profile in release.setup.LOCKS.items():
            target = host.target(system, "arm64")
            with self.subTest(target=target):
                self.assertEqual(host.RUNTIME_LOCKS[target], profile[:2])
                (wheel,) = (
                    digest
                    for filename, digest, _ in release.setup.pins(profile)
                    if filename.startswith("yara_python-")
                )
                self.assertEqual(
                    [(name, digest) for name, _, digest in host.YARA_NATIVE[target]],
                    [release.YARA_PARSER[wheel][:2], release.YARA_CRYPTO[wheel][:2]],
                )

    def test_picklescan_source_scope_in_native_sbom(self):
        import json

        evidence = json.loads(
            (release.ROOT / "results/picklescan-notices-dev33.json").read_bytes()
        )
        for target, count in (
            ("darwin", 7),
            ("linux", 8),
            ("linux-x86_64", 8),
            ("windows-x86_64", 5),
        ):
            name = {"darwin": "macos-arm64", "linux": "linux-arm64"}.get(target, target)
            ref = evidence["wheels"][name]
            member = ref["member"]
            row = dict(
                name="modelaudit-picklescan",
                version="0.2.0",
                native={member: ref["member_sha256"]},
                **{k: ref[k] for k in ("wheel", "sha256", "source")},
            )
            release.attach_rust_reference(row, target)
            props = release.library_properties(row, member)
            prefix = "mavris:rust:source:"
            self.assertEqual(props[prefix + "status"], "SOURCE_EVIDENCE_ONLY")
            crates = [
                json.loads(v)
                for key, v in props.items()
                if key.startswith(prefix + "crate:")
            ]
            self.assertEqual(len(crates), 19)
            self.assertEqual(sum(r["version_marker"] for r in crates), count)
            self.assertEqual(sum(len(r["notices"]) for r in crates), 42)
            self.assertEqual(release.library_properties(row, "different.so"), {})
            for field, value in (
                ("native", {member: "0" * 64}),
                ("source", "unknown"),
                ("version", "0.2.1"),
                ("sha256", "0" * 64),
                ("wheel", "other.whl"),
            ):
                with self.assertRaisesRegex(RuntimeError, "Repeat PickleScan"):
                    release.attach_rust_reference({**row, field: value}, target)
            with self.assertRaisesRegex(RuntimeError, "No PickleScan"):
                release.attach_rust_reference(row, "unsupported")

    def test_companion_inventory_requires_locked_bytes_and_safe_members(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            file = folder / "toy-1.0.0.crate"
            pin = dict(
                name="toy",
                version="1.0.0",
                source="registry+https://github.com/rust-lang/crates.io-index",
            )

            def build(name, optional="LICENSE"):
                with tarfile.open(file, "w:gz") as archive:
                    for part, raw in (
                        (
                            "Cargo.toml",
                            f'[package]\nname="{name}"\nversion="1.0.0"\nlicense="MIT"'.encode(),
                        ),
                        (optional, b"synthetic notice"),
                    ):
                        member = tarfile.TarInfo("toy-1.0.0/" + part)
                        member.size = len(raw)
                        archive.addfile(member, io.BytesIO(raw))
                pin["checksum"] = companion.sha(file.read_bytes())

            build("toy")
            notices = {}
            result = companion.crate(folder, pin, notices)
            self.assertEqual(notices[result["notices"]["LICENSE"]], b"synthetic notice")
            file.write_bytes(file.read_bytes() + b"x")
            with self.assertRaisesRegex(RuntimeError, "drift"):
                companion.crate(folder, pin, {})
            for name, part in (
                ("other", "LICENSE"),
                ("toy", "README"),
                ("toy", "../LICENSE"),
            ):
                build(name, part)
                with self.assertRaises(RuntimeError):
                    companion.crate(folder, pin, {})

    def test_companion_sparse_registry(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            file = folder / "toy"
            row = dict(name="toy", version="1.0.0", sha256="a" * 64)
            entry = (
                '{"name":"toy","vers":"1.0.0","cksum":"'
                + row["sha256"]
                + '","yanked":false}'
            )
            file.write_text(entry)
            result = companion.registry_entry(folder, row)
            self.assertFalse(result["yanked"])
            self.assertEqual(result["source"], "https://index.crates.io/3/t/toy")
            file.write_text(entry.replace("false", "true"))
            self.assertTrue(companion.registry_entry(folder, row)["yanked"])
            for bad in (
                entry + "\n" + entry,
                entry.replace("1.0.0", "1.1.0"),
                entry.replace("a" * 64, "b" * 64),
                entry.replace("false", "0"),
            ):
                file.write_text(bad)
                with self.assertRaises(RuntimeError):
                    companion.registry_entry(folder, row)

    def test_companion_marker_scope(self):
        revision = companion.RUST.encode()
        sample = b"rustc/" + revision + b"/src/once_cell-1.21.4/file"
        self.assertEqual(companion.markers(sample), ["once_cell-1.21.4"])
        self.assertEqual(
            companion.markers(sample.replace(b"/", b"\\")), ["once_cell-1.21.4"]
        )
        with self.assertRaises(RuntimeError):
            companion.markers(sample + b"rustc/" + b"0" * 40 + b"/")
        with self.assertRaises(RuntimeError):
            companion.markers(b"no revision marker")

    def test_publication_platform_subject(self):
        for target in publisher.REVIEWED:
            pins = list(publisher.pins(publisher.profile(target)))
            names = [name for name, _, _ in pins if name.startswith("yara_python-")]
            self.assertEqual(len(names), 1)
            name = names[0]
            signed = publisher.signed_name(target, "yara-python", name)
            if target.startswith("linux-"):
                self.assertNotEqual(name, signed)
                self.assertEqual(signed, publisher.REORDERED[target])
                for changed in (
                    name.replace("4.5.4", "4.5.5"),
                    name.replace("cp312", "cp311"),
                    name.replace("manylinux2014", "manylinux1"),
                    name.replace("aarch64", "armv7l").replace("x86_64", "i686"),
                    signed,
                ):
                    with self.assertRaises(RuntimeError):
                        publisher.signed_name(target, "yara-python", changed)
            else:
                self.assertEqual(name, signed)
            self.assertEqual(name, publisher.signed_name(target, "other", name))

    def test_publication_gaps_must_match_reviewed_files(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            response = root / "example.json.response"
            reason = "NO_PYPI_RECORD_AT_REVIEW"
            response.write_text('{"message":"No provenance available for demo.whl"}')
            publisher.check_gap(root, "example", "demo.whl", "", reason)
            with self.assertRaises(RuntimeError):
                publisher.check_gap(root, "example", "other.whl", "", reason)
            (root / "example.json").write_text("{}")
            with self.assertRaises(RuntimeError):
                publisher.check_gap(root, "example", "demo.whl", "", reason)

    def test_native_advisory_bounds(self):
        compare = native_advisories.compare
        page = (
            '<h2 id="CVE-2000-0000">CVE-2000-0000</h2>'
            '<span>Severity</span></div><div class="col-span-5">Low</div>'
            '<span>Affected</span><ul><li>from 3.5.1 before 3.5.10 </li></ul>'
        )
        for version, expected in (("3.5.0", False), ("3.5.1", True),
                                  ("3.5.9", True), ("3.5.10", False)):
            rows = compare("3.5", version, page, 1)
            self.assertIs(rows["CVE-2000-0000"]["in_range"], expected)
        for bad in (
            page + page,
            page.replace("before", "through"),
            page.replace("3.5.10", "3.5.0"),
            page.replace("3.5.10", "3.6.1"),
            page.replace("</ul>", "<li>unknown</li></ul>"),
            page.replace("Low", "Unknown"),
        ):
            with self.assertRaises(RuntimeError):
                compare("3.5", "3.5.1", bad, bad.count("<h2"))
        with self.assertRaises(RuntimeError):
            compare("3.5", "3.5.1", page, 2)

    def test_native_host_marker_separate_from_wheels(self):
        page = (
            b'<h2 id="CVE-2000-0000">CVE-2000-0000</h2>'
            b'<span>Severity</span></div><div class="col-span-5">Low</div>'
            b'<span>Affected</span><ul><li>from 3.5.0 before 3.5.11 </li></ul>'
        )
        with tempfile.TemporaryDirectory() as work, patch.dict(
            native_advisories.SNAPSHOTS,
            {"3.5": (1, hashlib.sha256(page).hexdigest())},
        ):
            root = Path(work)
            snapshot = root / "3.5.html"
            snapshot.write_bytes(page)
            library = root / "private-marker"

            def check(data, expected=None):
                library.write_bytes(data)
                return native_advisories.host_comparison(
                    root, library, expected or hashlib.sha256(data).hexdigest()
                )

            marker = b"OpenSSL 3.5.10 1 Dec 2026"
            report = check(marker)
            self.assertEqual(report["scope"], "HOST_MARKER_ONLY")
            self.assertEqual(set(report["matches"]), {"CVE-2000-0000"})
            self.assertNotIn(library.name, repr(report))
            self.assertFalse(check(b"OpenSSL 3.5.11 22 Dec 2026")["matches"])
            for bad in (
                b"",
                marker + b" OpenSSL 3.5.0 1 Dec 2026",
                b"OpenSSL 4.1.1 1 Dec 2026",
            ):
                with self.assertRaises(RuntimeError):
                    check(bad)
            with self.assertRaises(RuntimeError):
                check(marker, "0"*64)
            snapshot.write_bytes(page + b" ")
            with self.assertRaises(RuntimeError):
                check(marker)

    def test_native_legacy_patch_order(self):
        sequence = ["1.1.1", "1.1.1a", "1.1.1w", "1.1.1z", "1.1.1za", "1.1.1zk"]
        keys = [native_advisories.order("1.1.1", v) for v in sequence]
        self.assertTrue(all(a < b for a, b in zip(keys, keys[1:])))
        for bad in ("1.1.1rc1", "1.1.1aa", "1.1.2", "1.1.10"):
            with self.assertRaises(RuntimeError):
                native_advisories.order("1.1.1", bad)

    def test_release_closure_excludes_disconnected_pins(self):
        rows = {
            "mavris": dict(version="1", requires=['scanner; extra == "scanners"']),
            "scanner": dict(version="1", requires=["binding"]),
            "binding": dict(version="1", requires=[]),
            **{name: dict(requires=[]) for name in release.ASSETS},
        }
        release.check_closure(rows, "linux", ("mavris",))
        with self.assertRaisesRegex(RuntimeError, "Absent release component"):
            release.check_closure(rows, "linux", ("missing",))
        rows.update(
            a=dict(version="1", requires=["b"]), b=dict(version="1", requires=["a"])
        )
        with self.assertRaisesRegex(
            RuntimeError, "Unreachable pinned components: a, b"
        ):
            release.check_closure(rows, "linux", ("mavris",))
        rows["binding"]["requires"] = ['a; sys_platform == "win32"']
        release.check_closure(rows, "windows-x86_64", ("mavris",))
        with self.assertRaisesRegex(RuntimeError, "Unreachable"):
            release.check_closure(rows, "linux-x86_64", ("mavris",))

    def test_scipy_mac_runtime_notice_scope(self):
        libs = release.SCIPY_MAC_LIBS
        wheel = release.SCIPY_MAC_WHEEL
        notices = {release.SCIPY_LICENSE: release.SCIPY_MAC_NOTICE}
        records = release.scipy_mac_evidence(wheel, libs, notices)
        self.assertEqual(set(records), set(libs))
        for name, row in records.items():
            applies = Path(name).match(row["notice_pattern"])
            self.assertEqual(applies, "terms" in row)
            self.assertEqual(applies, "libquadmath" not in name)
            if not applies:
                self.assertIn("UNRESOLVED", row["scope"])

                self.assertEqual(
                    row["supplemental_notice_sha256"], release.QUADMATH_NOTICE
                )
            else:
                self.assertNotIn("supplemental_notice_sha256", row)

    def test_crc32c_native_notice(self):
        wheel = release.CRC_MAC_WHEEL
        member = release.CRC_MAC_MEMBER
        libs = {member: release.CRC_MAC_HASH}
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "LICENSES").mkdir()
            (folder / release.CRC_PATH).write_bytes(b"wrong notice")
            output = folder / "LICENSES" / (release.CRC_NOTICE + ".txt")
            for pin, files, root in (
                ("0" * 64, libs, release.ROOT),
                (wheel, {member: "0" * 64}, release.ROOT),
                (wheel, {}, release.ROOT),
                (wheel, {**libs, "extra.dylib": release.CRC_MAC_HASH}, release.ROOT),
                (wheel, libs, folder),
            ):
                with self.assertRaises(RuntimeError):
                    release.crc_mac_evidence(pin, files, root, folder)
                self.assertFalse(output.exists())
            record = release.crc_mac_evidence(wheel, libs, release.ROOT, folder)
            self.assertEqual(record[member]["terms"], "BSD-3-Clause")
            self.assertEqual(output.read_bytes(), (release.ROOT / release.CRC_PATH).read_bytes())

    def test_linux_companion_declarations(self):
        from fnmatch import fnmatchcase

        with tempfile.TemporaryDirectory() as work:
            out = Path(work)
            (out / "LICENSES").mkdir()
            counts = {}
            for pin, (target, package, libs) in release.LINUX_COMPANIONS.items():
                notices = {}
                if package != "google-crc32c":
                    path, sha = release.LINUX_MATH_NOTICES[package]
                    notices[path] = sha

                def review(system=target, members=libs, texts=notices):
                    return release.linux_companion_evidence(
                        system, package, pin, members, texts, release.ROOT, out
                    )

                rows = review()
                self.assertEqual(set(rows), set(libs))
                counts[target, package] = len(rows)
                for member, note in rows.items():
                    if package == "google-crc32c":
                        self.assertEqual(note["notice_sha256"], release.CRC_NOTICE)
                        self.assertEqual(note["terms"], "BSD-3-Clause")
                    elif fnmatchcase(member, note["notice_pattern"]):
                        self.assertIn("openblas", member)
                        self.assertEqual(
                            "gcc_runtime_terms" in note, package == "numpy"
                        )
                        self.assertIn("lapack_terms", note)
                    else:
                        self.assertIn(".so.", member)
                        self.assertIn("UNRESOLVED", note["scope"])
                        self.assertNotIn("terms", note)
                for files in (
                    {},
                    {**libs, member: "0" * 64},
                    {**libs, "x.libs/x.so": "1" * 64},
                ):
                    with self.assertRaises(RuntimeError):
                        review(members=files)
                with self.assertRaises(RuntimeError):
                    review(system="darwin")
                if notices:
                    with self.assertRaises(RuntimeError):
                        review(texts={path: "f" * 64})
            for target, n in (("linux", 3), ("linux-x86_64", 5)):
                self.assertEqual(counts[target, "scipy"], n)
                self.assertEqual(counts[target, "numpy"], 1)
                self.assertEqual(counts[target, "google-crc32c"], 1)

    def test_quadmath_supplement_matches_source_only(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "LICENSES").mkdir()
            path = folder / release.QUADMATH_PATH
            output = folder / "LICENSES" / (release.QUADMATH_NOTICE + ".txt")
            path.write_bytes(b"not the approved notice")
            with self.assertRaises(RuntimeError):
                release.quadmath_notice(folder, folder)
            self.assertFalse(output.exists())
            path.unlink()
            path.symlink_to(release.ROOT / release.QUADMATH_PATH)
            with self.assertRaises(RuntimeError):
                release.quadmath_notice(folder, folder)
            release.quadmath_notice(release.ROOT, folder)
            self.assertEqual(output.read_bytes(), path.read_bytes())

    def test_quadmath_sun_notices(self):
        rows = release.scipy_mac_evidence(
            release.SCIPY_MAC_WHEEL,
            release.SCIPY_MAC_LIBS,
            {release.SCIPY_LICENSE: release.SCIPY_MAC_NOTICE},
        )
        self.assertEqual(len(release.QUADMATH_SUN), 2)
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "LICENSES").mkdir()
            release.quadmath_notice(release.ROOT, folder)
            for key, (path, source, digest) in release.QUADMATH_SUN.items():
                text = (release.ROOT / path).read_bytes()
                self.assertEqual(
                    (folder / "LICENSES" / (digest + ".txt")).read_bytes(), text
                )
                for member, row in rows.items():
                    if "libquadmath" in member:
                        self.assertEqual(row[key + "_notice_sha256"], digest)
                        self.assertTrue(row[key + "_source"].endswith(source))
                    else:
                        self.assertNotIn(key + "_notice_sha256", row)
                fake = folder / path
                fake.write_bytes(text + b"changed")
                with self.assertRaisesRegex(RuntimeError, "Changed component"):
                    release.component_notice(fake, digest, folder)

    def test_scipy_mac_rejects_substitutions(self):
        libs = release.SCIPY_MAC_LIBS
        wheel = release.SCIPY_MAC_WHEEL
        notices = {release.SCIPY_LICENSE: release.SCIPY_MAC_NOTICE}
        for args in (
            ("0" * 64, libs, notices),
            (wheel, libs, {}),
            (wheel, libs, {release.SCIPY_LICENSE: "0" * 64}),
            (wheel, {}, notices),
            (wheel, {**libs, next(iter(libs)): "0" * 64}, notices),
            (wheel, {**libs, "extra.dylib": "0" * 64}, notices),
        ):
            with self.assertRaises(RuntimeError):
                release.scipy_mac_evidence(*args)

    def test_authenticode_notice_bound_to_yara_extension(self):
        self.assertEqual(set(release.YARA_CRYPTO), set(release.YARA_PARSER))
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "LICENSES").mkdir()
            (folder / release.YARA_PARSER_PATH).write_bytes(b"changed")
            for wheel, (member, checksum, observed) in release.YARA_PARSER.items():
                crypto = release.YARA_CRYPTO[wheel]
                native = {member: checksum}
                if crypto:
                    native[crypto[0]] = crypto[1]
                for bad in (
                    {},
                    {**native, member: "0" * 64},
                    {**native, "extra.so": checksum},
                ):
                    with self.assertRaises(RuntimeError):
                        release.yara_parser_evidence(wheel, bad, release.ROOT, folder)
                result = release.yara_parser_evidence(
                    wheel, native, release.ROOT, folder
                )
                self.assertEqual(observed, not member.endswith(".pyd"))
                if not observed:
                    self.assertEqual(result, {})
                    continue
                self.assertEqual(list(result), [member])
                self.assertEqual(result[member]["terms"], "MIT")
                notice = result[member]["notice_sha256"]
                self.assertEqual(
                    release.digest(folder / "LICENSES" / (notice + ".txt")),
                    release.YARA_PARSER_NOTICE,
                )
                with self.assertRaises(RuntimeError):
                    release.yara_parser_evidence(wheel, native, folder, folder)

    def test_engine_notices_are_separate_from_binding_and_parser(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "LICENSES").mkdir()
            wheel = next(
                w
                for w, (member, _, _) in release.YARA_PARSER.items()
                if "darwin" in member
            )
            member, checksum, _ = release.YARA_PARSER[wheel]
            library, lib_hash, _ = release.YARA_CRYPTO[wheel]
            native = {member: checksum, library: lib_hash}
            for path in [release.YARA_PARSER_PATH] + [
                v[0] for v in release.YARA_ENGINE_NOTICES.values()
            ]:
                (folder / path).write_bytes((release.ROOT / path).read_bytes())
            result = release.yara_parser_evidence(wheel, native, folder, folder)[member]
            self.assertEqual(result["tlshc_terms"], "Apache-2.0 OR BSD-3-Clause")
            self.assertEqual(result["dotnet_terms"], "Apache-2.0")
            self.assertEqual(
                result["bison_terms"], "GPL-3.0-or-later WITH Bison-exception-2.2"
            )
            self.assertEqual(result["engine_authors_terms"], "BSD-3-Clause")
            self.assertEqual(result["lexer_headers_terms"], "BSD-3-Clause")
            self.assertNotEqual(
                result["lexer_headers_notice_sha256"],
                result["engine_authors_notice_sha256"],
            )
            for key, (path, sha, *_) in release.YARA_ENGINE_NOTICES.items():
                self.assertEqual(result[key + "_notice_sha256"], sha)
                self.assertEqual(
                    release.digest(folder / "LICENSES" / (sha + ".txt")), sha
                )
                original = (folder / path).read_bytes()
                (folder / path).write_bytes(original[:-1])
                with self.assertRaisesRegex(RuntimeError, "Changed component notice"):
                    release.yara_parser_evidence(wheel, native, folder, folder)
                (folder / path).write_bytes(original)

    def test_native_notices_require_exact_wheel_member_and_marker(self):
        with tempfile.TemporaryDirectory() as work:
            out = Path(work)
            (out / "LICENSES").mkdir()
            with self.assertRaises(RuntimeError):
                release.crypto_evidence("0" * 64, {}, out)
            for wheel, pin in release.YARA_CRYPTO.items():
                if not pin:
                    self.assertEqual(release.crypto_evidence(wheel, {}, out), {})
                    with self.assertRaises(RuntimeError):
                        release.crypto_evidence(wheel, {"libcrypto": ("x", [])}, out)
                    continue
                member, digest, version = pin
                marker, _, checksum, _ = release.CRYPTO_NOTICES[version]
                valid = {member: (digest, [marker])}
                review = release.crypto_evidence(wheel, valid, out)
                self.assertEqual(review[member]["notice_sha256"], checksum)
                self.assertEqual(
                    release.digest(out / "LICENSES" / (checksum + ".txt")), checksum
                )
                for bad in (
                    {},
                    {"other": valid[member]},
                    {member: ("0" * 64, [marker])},
                    {member: (digest, [])},
                    {member: (digest, [marker, "extra"])},
                ):
                    with self.assertRaises(RuntimeError):
                        release.crypto_evidence(wheel, bad, out)
                (out / "LICENSES" / f"OpenSSL-{version}.txt").write_bytes(b"altered")
                with (
                    patch.object(release, "ROOT", out),
                    self.assertRaises(RuntimeError),
                ):
                    release.crypto_evidence(wheel, valid, out)

    def test_cryptography_notice_cannot_cross_packages_or_wheels(self):
        with tempfile.TemporaryDirectory() as work:
            out = Path(work)
            (out / "LICENSES").mkdir()
            for wheel, (member, checksum, release_id) in release.PYCA_CRYPTO.items():
                marker, source, notice, _ = release.CRYPTO_NOTICES[release_id]
                valid = {member: (checksum, [marker])}
                result = release.crypto_evidence(
                    wheel, valid, out, package="cryptography"
                )
                self.assertTrue(result[member]["source"].endswith(source))
                self.assertEqual(result[member]["notice_sha256"], notice)
                self.assertEqual(release.digest(out / "LICENSES" / (notice + ".txt")), notice)
                with self.assertRaises(RuntimeError):
                    release.crypto_evidence(wheel, valid, out)
                for bad in (
                    {},
                    {"another": valid[member]},
                    {member: ("0" * 64, [marker])},
                    {member: (checksum, ["wrong"])},
                    {**valid, "extra": valid[member]},
                ):
                    with self.assertRaises(RuntimeError):
                        release.crypto_evidence(wheel, bad, out, package="cryptography")

    def test_exported_notices_must_match_their_own_members(self):
        with tempfile.TemporaryDirectory() as work:
            copy = Path(work) / "copy"
            copy.write_bytes(b"fixture")
            checksum = release.digest(copy)
            for name in ("THIRD_PARTY_NOTICES.md", "NOTICE.md", "LICENSE", "LICENSES/test.txt"):
                meta = f"mavris-{release.setup.VERSION}.dist-info/licenses/{name}"
                valid = {"mavris/" + name: checksum, meta: checksum}
                release.check_notice_copy(name, copy, valid)
                with self.assertRaises(RuntimeError):
                    release.check_notice_copy(name, copy, {"other": checksum})
                with self.assertRaises(RuntimeError):
                    release.check_notice_copy(name, copy, {key: "0" * 64 for key in valid})
            with self.assertRaises(RuntimeError):
                release.check_notice_copy("NOTICE.md", copy, {"mavris/NOTICE.md": checksum})

    def test_portable_layout(self):
        layout = {}
        for path in ("toy/Café.py", "toy.data/scripts/mavris", "toy/regular.py"):
            release.register(layout, release.destination(path))
        for path in (
            "toy.data/purelib/TOY/CAFE\u0301.PY",
            "toy.data/scripts/MAVRIS.exe",
            "toy/regular.py/nested",
            "toy",
            "toy.data/scripts/python",
            "toy.data/headers/a.h",
            "../file",
            "a//b",
            "/root",
            "toy/COM1.txt",
            "toy/trailing. ",
            "x:stream",
            "toy\\nested",
            "sitecustomize.py",
            "toy.data/platlib/fixture.pth",
        ):
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                release.register(layout.copy(), release.destination(path))

    def test_record_and_command_ownership(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "toy-1-py3-none-any.whl"

            def fixture(command="tool", extra=None, corrupt=False):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr(
                        "toy-1.dist-info/METADATA", "Name: toy\nVersion: 1\n"
                    )
                    archive.writestr(
                        "toy-1.dist-info/entry_points.txt",
                        f"[console_scripts]\n{command}=toy:main\n",
                    )
                    if extra:
                        archive.writestr(extra, b"inert")
                    record(archive, corrupt)

            def inspect():
                layout = {}
                release.register(layout, "bin/model-audit")
                release.wheel(
                    path, release.digest(path), "test", Path(temp), layout=layout
                )
                return layout

            fixture()
            self.assertIn("command/tool", inspect())
            fixture("Model-Audit")
            with self.assertRaisesRegex(RuntimeError, "Colliding"):
                inspect()
            fixture(extra="mavris/injected.py")
            with self.assertRaisesRegex(RuntimeError, "shadows"):
                inspect()
            fixture()
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("unrecorded.py", b"inert")
            with self.assertRaisesRegex(RuntimeError, "missing from RECORD"):
                inspect()
            fixture(corrupt=True)
            with self.assertRaisesRegex(RuntimeError, "RECORD mismatch"):
                inspect()

    def test_archive_import_repeats_are_not_deduplicated(self):
        names = b"fixture.pyd\n" * 2
        obj = (
            b"File: <stdin>(fixture.pyd)\nFormat: COFF-x86-64\n"
            b"Arch: x86_64\nAddressSize: 64bit"
        )
        stub = (
            b"File: fixture.pyd\nFormat: COFF-import-file-x86-64\n"
            b"Type: code\nName type: name\nExport name: PyInit_fixture\n"
            b"Symbol: __imp_PyInit_fixture\nSymbol: PyInit_fixture"
        )
        headers = obj + b"\n\n" + stub
        target = native_links.PROFILES["windows-x86_64"][1:]
        rows = native_links.archive_headers(names, headers, *target)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["symbol"], "PyInit_fixture")
        # A compiled extension can export ordinary functions as well.
        extra = stub.replace(b"PyInit_fixture", b"fixture_math")
        members = native_links.archive_headers(
            names + b"fixture.pyd\n", headers + b"\n\n" + extra, *target
        )
        pe = (
            b"File: <stdin>\nFormat: COFF-x86-64\nArch: x86_64\nAddressSize: 64bit\n"
            b"Export {\n  Ordinal: 1\n  Name: PyInit_fixture\n  RVA: 0x10\n}\n"
            b"Export {\n  Ordinal: 2\n  Name: fixture_math\n  RVA: 0x20\n}\n"
        )
        self.assertEqual(native_links.check_exports(pe, members, "fixture.pyd"), 2)
        for bad in (
            pe.replace(b"fixture_math", b"other"),
            pe[:-5],
            pe.replace(b"fixture_math", b"PyInit_fixture"),
        ):
            with self.assertRaises(RuntimeError):
                native_links.check_exports(bad, members, "fixture.pyd")
        with self.assertRaises(RuntimeError):
            native_links.check_exports(pe, members, "other.pyd")
        for bad in (
            obj,
            headers.replace(b"__imp_", b"bad"),
            headers.replace(b"Arch: x86_64", b"Arch: aarch64"),
        ):
            with self.assertRaises(RuntimeError):
                native_links.archive_headers(names, bad, *target)

    def test_archive_headers_must_match_order(self):
        names = b"a.o\nb.o\n"
        headers = b"\n\n".join(
            b"File: <stdin>(" + item + b")\nFormat: elf64-littleaarch64\n"
            b"Arch: aarch64\nAddressSize: 64bit\nLoadName: <Not found>"
            for item in names.splitlines()
        )
        target = native_links.PROFILES["linux-arm64"][1:]
        self.assertEqual(len(native_links.archive_headers(names, headers, *target)), 2)
        for bad in (b"", b"b.o\na.o\n", names + b"c.o\n"):
            with self.assertRaises(RuntimeError):
                native_links.archive_headers(bad, headers, *target)

    def test_native_architecture_and_complete_import_table(self):
        blob = (
            b"File: <stdin>\nFormat: elf64-x86-64\nArch: x86_64\n"
            b"AddressSize: 64bit\nLoadName: <Not found>\nNeededLibraries [\n  libfixture.so\n]\n"
        )
        fmt, arch = native_links.PROFILES["linux-x86_64"][1:]
        self.assertEqual(native_links.imports(blob, fmt, arch), ["libfixture.so"])
        for bad in (blob[:-2], blob + blob, blob.replace(b"x86_64", b"aarch64")):
            with self.assertRaises(RuntimeError):
                native_links.imports(bad, fmt, arch)

    def test_linux_dynamic_search(self):
        blob = b"""
File: <stdin>
Format: elf64-littleaarch64
Arch: aarch64
AddressSize: 64bit
LoadName: <Not found>
DynamicSection [ (2 entries)
  Tag Type Name/Value
  0x000000000000000F RPATH Library rpath: [$ORIGIN/fixture.libs]
  0x0000000000000001 NEEDED Shared library: [libtest.so]
]
"""
        read = native_links.elf_search
        self.assertEqual(read(blob, ["libtest.so"]), {"RPATH": "$ORIGIN/fixture.libs"})
        for bad in (
            blob[:-2],
            blob.replace(b"RPATH", b"RUNPATH"),
            blob.replace(b"libtest", b"libother"),
            blob.replace(b"NEEDED Shared library", b"RPATH Library rpath"),
        ):
            with self.assertRaises(RuntimeError):
                read(bad, ["libtest.so"])

    def test_linux_private_imports(self):
        def artifact(member, deps, **dynamic):
            return dict(
                wheel="fixture-1.whl",
                wheel_sha256="a" * 64,
                member=member,
                sha256="b" * 64,
                status="DIRECT_IMPORTS",
                imports=deps,
                dynamic=dynamic,
            )

        extension = artifact(
            "pkg/test.so", ["liba.so", "libc.so.6"], RPATH="$ORIGIN/../fixture.libs"
        )
        first = artifact(
            "fixture.libs/liba.so", ["libb.so"], RPATH="$ORIGIN", SONAME="liba.so"
        )
        second = artifact("fixture.libs/libb.so", [], SONAME="libb.so")
        bind = native_links.bind_linux
        bind([extension, first, second], "aarch64")
        self.assertEqual(
            first["companions"]["libb.so"],
            dict(member=second["member"], sha256=second["sha256"]),
        )
        for changes in (
            dict(wheel_sha256="c" * 64),
            dict(wheel="other-1.whl"),
            dict(member="../liba.so"),
            dict(dynamic=dict(SONAME="liba.so", RPATH="$ORIGIN:/tmp")),
            dict(dynamic=dict(SONAME="libb.so", RPATH="$ORIGIN")),
            dict(imports=["libb.so", "libb.so"]),
            dict(imports=["unknown.so"]),
        ):
            with self.assertRaises(RuntimeError):
                bind([extension, {**first, **changes}, second], "aarch64")
        for rows in (
            [extension, first],
            [extension, first, second, second],
            [artifact("ext.so", [], RPATH="/tmp")],
            [artifact("ext.so", [], SONAME="foreign")],
            [
                extension,
                first,
                second,
                artifact("other.libs/libb.so", [], SONAME="libb.so"),
            ],
            [
                first,
                {
                    **second,
                    "imports": ["liba.so"],
                    "dynamic": dict(SONAME="libb.so", RPATH="$ORIGIN"),
                },
            ],
        ):
            with self.assertRaises(RuntimeError):
                bind(rows, "aarch64")

    def test_linux_version_requirements(self):
        fmt, arch = native_links.PROFILES["linux-arm64"][1:]
        deps = ["libc.so.6"]

        def parse(*versions, count=None, library=deps[0], machine=arch, flag="0"):
            text = f"File: <stdin>\nFormat: {fmt}\nArch: {machine}\nAddressSize: 64bit\nVersionDefinitions [\n  Name: GLIBC_2.40\n]\nVersionRequirements [\n"
            if versions:
                text += "  Dependency {\n    Version: 1\n"
                text += f"    Count: {count if count is not None else len(versions)}\n    FileName: {library}\n    Entries [\n"
                for version in versions:
                    text += (
                        "      Entry {\n        Hash: 1\n        Flags [ (0x0)\n        ]\n        Index: 2\n        Name: "
                        + version
                        + "\n      }\n"
                    )
                text += "    ]\n  }\n"
            if flag != "0":
                text = text.replace(
                    "Flags [ (0x0)", f"Flags [ (0x{flag})\n          Weak (0x{flag})"
                )
            return native_links.elf_requirements((text + "]").encode(), deps, fmt, arch)

        self.assertEqual(
            parse("GLIBC_2.18", flag="2")["weak_version_needs"],
            {deps[0]: ["GLIBC_2.18"]},
        )
        with self.assertRaises(RuntimeError):
            parse("GLIBC_2.18", flag="3")
        self.assertIsNone(parse()["highest_glibc"])
        ok = parse("GLIBC_2.9", "GLIBC_2.28", "GLIBC_2.2.5", "GLIBCXX_3.4.29")
        self.assertEqual(ok["highest_glibc"], "2.28")
        self.assertFalse(ok["above_glibc_2_28"])
        self.assertTrue(parse("GLIBC_2.28.1")["above_glibc_2_28"])
        self.assertTrue(parse("GLIBC_2.34")["above_glibc_2_28"])
        for kw in (dict(count=2), dict(library="other"), dict(machine="x86_64")):
            with self.assertRaises(RuntimeError):
                parse("GLIBC_2.17", **kw)
        for args in (("GLIBC_PRIVATE",), ("GLIBC_2.17", "GLIBC_2.17")):
            with self.assertRaises(RuntimeError):
                parse(*args)
        for data in (b"[]", b"[{}]", b"["):
            with self.assertRaises(RuntimeError):
                native_links.elf_requirements(data, deps, fmt, arch)

    def test_observed_private_bindings_are_not_static_declarations(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            source, direct, other = "a.so", "a.libs/libX.so", "a.libs/libY.so"
            images = {source, direct, other}
            (root / "a.libs").mkdir()
            for name in images:
                (root / name).touch()
            declared = {(source, direct)}

            def trace(target):
                return (
                    f"  1: binding file {root / source} [0] to {root / target} [0]: "
                    "normal symbol `fixture' [V_1]\n"
                ).encode()

            parse = native_images.bindings
            result = parse(trace(direct) * 2, root, images, declared)
            self.assertFalse(result["review_required"])
            self.assertEqual(result["observed"][0]["symbols"], 1)
            result = parse(trace(other), root, images, declared)
            self.assertTrue(result["review_required"])
            self.assertEqual(result["not_observed"], [(source, direct)])
            self.assertFalse(result["observed"][0]["direct"])
            self.assertEqual(result["observed"][0]["provider"], other)
            for bad in (b"", trace(other), trace(direct).replace(b"normal", b"unknown")):
                with self.assertRaises(ValueError):
                    parse(bad, root, {source, direct}, declared)
            with self.assertRaises(ValueError):
                native_images.routes(root / source, {})

    def test_linux_versioned_symbol_table(self):
        table = (
            b"Symbol table '.dynsym' contains 5 entries:\n"
            b"Num: Value Size Type Bind Vis Ndx Name\n"
            b"0: 0000 0 NOTYPE LOCAL DEFAULT UND\n"
            b"1: 0000 0 FUNC GLOBAL DEFAULT UND read_it@DEMO_1\n"
            b"2: 0001 4 OBJECT GLOBAL DEFAULT 4 data@@DEMO_2\n"
            b"3: 0000 0 OBJECT GLOBAL DEFAULT ABS DEMO_2@@DEMO_2\n"
            b"4: 0000 0 FUNC GLOBAL DEFAULT UND other\n"
        )
        parse = native_links.elf_versioned_symbols
        self.assertEqual(
            parse(table),
            ({("DEMO_1", "read_it", "FUNC")}, {("DEMO_2", "data", "OBJECT")}),
        )
        for old, new in (
            (b"NOTYPE LOCAL", b"FUNC GLOBAL"),
            (b"4: 0000 0 FUNC GLOBAL DEFAULT UND other", b""),
            (b"5 entries", b"4 entries"),
            (b"2:", b"1:"),
            (b"@@DEMO_2", b"@DEMO_2"),
            (b"DEFAULT 4", b"HIDDEN 4"),
            (b"read_it@", b"read_it@@"),
            (b"other", b"read_it@DEMO_1"),
        ):
            with self.subTest(old=old), self.assertRaises(RuntimeError):
                parse(table.replace(old, new))

    def test_linux_requires_exact_versioned_export_from_paired_provider(self):
        check = native_links.match_linux_versions
        need = ("DEMO_1", "read_it", "FUNC")
        source = dict(
            member="caller.so",
            companions={"lib.so": {"member": "a/lib.so"}},
            version_needs={"lib.so": ["DEMO_1"]},
            _needs={need},
        )
        correct = dict(member="a/lib.so", _provides={need})
        unrelated = dict(member="b/lib.so", _provides={need})
        check([source, correct])
        self.assertEqual(source["companions"]["lib.so"]["versioned_symbols"], 1)
        for bad in (
            set(),
            {("DEMO_2", "read_it", "FUNC")},
            {("DEMO_1", "other", "FUNC")},
            {("DEMO_1", "read_it", "OBJECT")},
        ):
            with self.assertRaises(RuntimeError):
                check([source, dict(correct, _provides=bad), unrelated])
        for extra in ({"other.so": ["DEMO_1"]}, {"lib.so": ["DEMO_1", "DEMO_2"]}):
            with self.assertRaises(RuntimeError):
                check(
                    [
                        dict(source, version_needs=source["version_needs"] | extra),
                        correct,
                    ]
                )

    def test_mac_symbol_providers(self):
        dep = "@loader_path/yara_python.dylibs/libcrypto.3.dylib"
        system = "/usr/lib/libSystem.B.dylib"
        data = (
            b"   (undefined) external _fixture (from libcrypto)\n"
            b"   (undefined) external _other (from libSystem)\n"
            b"   (undefined) external _PyLong_FromLong (dynamically looked up)\n"
        )
        read = native_links.mac_symbols
        self.assertEqual(read(data, [dep, system]), {dep: {"_fixture"}})
        for bad in (
            b"",
            data + data,
            data.replace(b"libcrypto", b"unknown"),
            data.replace(b"libcrypto", b"libSystem"),
            data.replace(b"_PyLong_FromLong", b"_other_lookup"),
            data.replace(b"external", b"weak external"),
        ):
            with self.assertRaises(RuntimeError):
                read(bad, [dep, system])
        with self.assertRaises(RuntimeError):
            read(data, [dep, dep, system])
        with self.assertRaises(RuntimeError):
            read(data, [dep, system, "@loader_path/new.dylib"])

    def test_mac_export_provider_match(self):
        data = b"<stdin>:\n\nExports trie:\n0x0001  _one\n0x0002  _two [weak_def]\n"
        read = native_links.mac_exports
        self.assertEqual(read(data), {"_one", "_two"})
        for bad in (
            b"",
            data.replace(b"_two", b"_one"),
            data.replace(b"weak_def", b"re-export"),
            data + b"unexpected\n",
        ):
            with self.assertRaises(RuntimeError):
                read(bad)
        needs = {"a": {"_one"}, "b": {"_two"}}
        origin = dict(
            member="main",
            companions={"a": {"member": "left"}, "b": {"member": "right"}},
            required_symbols=needs,
        )
        left = dict(member="left", exports={"_one"})
        right = dict(member="right", exports={"_two"})
        match = native_links.match_mac_symbols
        match([origin, left, right])
        for rows in (
            [origin, dict(left, exports=set()), right],
            [origin, dict(left, exports={"_two"}), dict(right, exports={"_one"})],
            [dict(origin, required_symbols={"a": {"_one"}}), left, right],
        ):
            with self.assertRaises(RuntimeError):
                match(rows)

    def test_mac_companion_binding(self):
        dep = "@loader_path/../.dylibs/libfixture.dylib"
        system = "/usr/lib/libSystem.B.dylib"
        source = dict(
            wheel="one.whl",
            wheel_sha256="a" * 64,
            member="pkg/sub/main.so",
            imports=[system, dep],
            status="DIRECT_IMPORTS",
            sha256="b" * 64,
        )
        lib = dict(
            source,
            member="pkg/.dylibs/libfixture.dylib",
            imports=[system],
            sha256="c" * 64,
        )
        native_links.bind_macos([source, lib])
        self.assertEqual(
            source["companions"],
            {dep: dict(member=lib["member"], sha256=lib["sha256"])},
        )
        self.assertEqual(lib["companions"], {})
        with self.assertRaises(RuntimeError):
            native_links.bind_macos([dict(source, imports=[system]), lib])
        for changes in (
            dict(wheel="other.whl"),
            dict(wheel_sha256="d" * 64),
            dict(status="UNRESOLVED"),
            dict(member=lib["member"].upper()),
            dict(member="/abs.dylib"),
            dict(member="pkg/../libfixture.dylib"),
        ):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                native_links.bind_macos([source, dict(lib, **changes)])
        for rows in ([source], [source, lib, dict(lib, member=lib["member"].upper())]):
            with self.assertRaises(RuntimeError):
                native_links.bind_macos(rows)
        for deps in (
            [dep, dep],
            ["@rpath/libfixture.dylib"],
            ["/usr/lib/not-reviewed.dylib"],
            ["@loader_path/../../../pkg/.dylibs/libfixture.dylib"],
            ["@loader_path/../.dylibs//libfixture.dylib"],
            ["@loader_path/missing/../../.dylibs/libfixture.dylib"],
        ):
            with self.subTest(deps=deps), self.assertRaises(RuntimeError):
                native_links.bind_macos([dict(source, imports=deps), lib])

    def test_mach_install_name_is_not_import(self):
        blob = (
            b"MH_MAGIC_64 ARM64 ALL 0x00 DYLIB 3 100\n"
            b"Load command 0\n cmd LC_ID_DYLIB\n name own.dylib (offset 24)\n"
            b"Load command 1\n cmd LC_LOAD_DYLIB\n name @loader_path/other.dylib (offset 24)\n"
            b"Load command 2\n cmd LC_BUILD_VERSION\n  platform macos\n  sdk 27.1\n minos 15.0\n"
        )
        result = native_links.mac_requirements(blob)
        self.assertEqual(result["imports"], ["@loader_path/other.dylib"])
        self.assertEqual(result["minimum_macos"], "15.0")
        self.assertFalse(result["above_macos_15"])
        intel = blob.replace(b"ARM64", b"X86_64")
        self.assertEqual(native_links.mac_requirements(intel, cpu="x86_64"), result)
        for cpu in ("x86_64", "unknown", ".*"):
            with self.subTest(cpu=cpu), self.assertRaises(RuntimeError):
                native_links.mac_requirements(blob, cpu=cpu)
        for version in (b"15.0.1", b"15.1", b"16.0"):
            self.assertTrue(
                native_links.mac_requirements(blob.replace(b"15.0", version))[
                    "above_macos_15"
                ]
            )
        for bad in (
            blob.split(b"Load command 1")[0],
            blob.replace(b"ARM64", b"X86_64"),
            blob.replace(b"macos", b"ios"),
            blob.replace(b"minos", b"unknown"),
            blob.replace(b"15.0", b"15.0beta"),
            blob.replace(b"15.0", b"14.0\n minos 15.0"),
            blob.replace(b"LC_BUILD_VERSION", b"LC_VERSION_MIN_MACOSX"),
            blob.replace(
                b"LC_ID_DYLIB", b"LC_BUILD_VERSION\n platform macos\n minos 11.0"
            ),
            blob.replace(b"name @", b"bad @"),
        ):
            with self.assertRaises(RuntimeError):
                native_links.mac_requirements(bad)

    def test_windows_pe_requirements(self):
        blob = (
            b"File: <stdin>\nFormat: COFF-x86-64\nArch: x86_64\nAddressSize: 64bit\n"
            b"ImageFileHeader {\n  Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)\n}\n"
            b"    DelayImportDescriptorRVA: 0x0\n    DelayImportDescriptorSize: 0x0\n"
            b"    BoundImportRVA: 0x0\n    BoundImportSize: 0x0\n"
            b"Import {\n  Name: python312.dll\n}\n"
        )

        def read(data, abi="cp312", dep="python312.dll", member="a.pyd"):
            return native_links.windows_requirements(
                data, [dep], f"a-1-cp312-{abi}-win_amd64.whl", member
            )

        self.assertEqual(read(blob)["python_dll"], "python312.dll")
        stable = blob.replace(b"python312.dll", b"python3.dll")
        self.assertEqual(
            read(stable, "abi3", "python3.dll")["python_dll"], "python3.dll"
        )
        for bad in (
            blob.replace(b"AMD64", b"ARM64"),
            blob.replace(b"Size: 0x0", b"Size: 0x1"),
            blob.replace(b"BoundImportRVA", b"Missing"),
            blob + b"DelayImport {\n",
            blob + b"Import {\n  Name: other.dll\n}\n",
        ):
            with self.assertRaises(RuntimeError):
                read(bad)
        for kw in (dict(abi="abi3"), dict(dep="other.dll"), dict(member="a.dll")):
            with self.assertRaises(RuntimeError):
                read(blob, **kw)

    def test_windows_companions(self):
        def row(wheel, member, digest="b"):
            return dict(
                wheel=wheel,
                member=member,
                sha256=digest,
                status="DIRECT_IMPORTS",
                imports=["Kernel32.dll"],
            )

        app = row("one", "a.pyd")
        app["imports"].append("local.dll")
        app["required_symbols"] = {"local.dll": ["demo"]}
        local = row("one", "lib/LOCAL.dll")
        header = (
            b"File: <stdin>\nFormat: COFF-x86-64\nArch: x86_64\nAddressSize: 64bit\n"
        )
        record = b"Export {\n  Name: demo\n}\n"
        local["exports"] = native_links.windows_exports(header + record)
        with self.assertRaises(RuntimeError):
            native_links.windows_exports(header + record + record)
        sample = (
            header
            + b"ImageFileHeader {\n  Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)\n}\n"
        )
        sample += b"    DelayImportDescriptorRVA: 0x0\n    DelayImportDescriptorSize: 0x0\n    BoundImportRVA: 0x0\n    BoundImportSize: 0x0\n"
        sample += b"Import {\n  Name: local.dll\n  Symbol: demo (123)\n}\n"
        self.assertEqual(
            native_links.windows_requirements(sample, ["local.dll"], "one", "a.dll")[
                "required_symbols"
            ],
            app["required_symbols"],
        )
        with self.assertRaises(RuntimeError):
            native_links.windows_requirements(
                sample.replace(b"demo", b""), ["local.dll"], "one", "a.dll"
            )
        other = row("two", "local.dll")
        native_links.bind_windows([app, local, other])
        self.assertEqual(app["companion_digests"], {"local.dll": "b"})
        self.assertEqual(app["external_names"], ["kernel32.dll"])
        for rows in (
            [app, other],
            [app, dict(local, exports={"Demo"})],
            [app, dict(local, status="UNRESOLVED")],
            [local, dict(other, sha256="c")],
            [local, row("one", "local.dll")],
            [row("one", "python312.DLL")],
        ):
            with self.assertRaises(RuntimeError):
                native_links.bind_windows(rows)

    def test_windows_build_requires_colorama(self):
        rows = {"build": dict(requires=['colorama; os_name == "nt"'])}
        self.assertEqual(release.edges(rows, "linux-x86_64"), {"build": set()})
        with self.assertRaisesRegex(RuntimeError, "colorama"):
            release.edges(rows, "windows-x86_64")
        rows["colorama"] = dict(version="0.4.6", requires=[])
        self.assertEqual(release.edges(rows, "windows-x86_64")["build"], {"colorama"})
        self.assertFalse(set(release.CANDIDATES) & set(release.setup.LOCKS))

    def test_linux_machine_markers(self):
        rows = {
            "one": dict(requires=['two; platform_machine == "x86_64"']),
            "two": dict(version="1", requires=[]),
        }
        self.assertEqual(release.edges(rows, "linux-x86_64")["one"], {"two"})
        self.assertFalse(release.edges(rows, "linux")["one"])
        with self.assertRaises(KeyError):
            release.edges(rows, "unsupported")

    def test_candidate_abi_and_windows_native_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "toy-1-cp312-cp312-win_amd64.whl"

            def fixture(tag="cp312-cp312-win_amd64", python=">=3.12"):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr(
                        "toy-1.dist-info/METADATA",
                        f"Name: toy\nVersion: 1\nRequires-Python: {python}\n",
                    )
                    archive.writestr("toy-1.dist-info/WHEEL", f"Tag: {tag}\n")
                    archive.writestr("toy/example.LIB", b"inert")
                    record(archive)

            def inspect(target):
                return release.wheel(
                    path,
                    release.digest(path),
                    "test",
                    Path(temp),
                    target=target,
                    allowed=release.target_tags(target),
                )

            fixture()
            self.assertIn("toy/example.LIB", inspect("windows-x86_64")["native"])
            with self.assertRaisesRegex(RuntimeError, "tags"):
                inspect("linux-x86_64")
            fixture("py3-none-any")
            with self.assertRaisesRegex(RuntimeError, "tags"):
                inspect("windows-x86_64")
            fixture(python=">=3.13")
            with self.assertRaisesRegex(RuntimeError, "Python"):
                inspect("windows-x86_64")

    def test_hash_before_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "toy-1-py3-none-any.whl"
            path.write_bytes(b"not an archive")
            with self.assertRaisesRegex(RuntimeError, "unapproved wheel"):
                release.wheel(path, "0" * 64, "test", Path(temp))

    def test_missing_and_wrong_version(self):
        rows = {"one": dict(requires=["two>=2"])}
        for two in (None, "1"):
            if two:
                rows["two"] = dict(version=two, requires=[])
            with self.assertRaisesRegex(RuntimeError, "inconsistent requirement"):
                release.edges(rows, "linux")

    def test_markers_and_extras(self):
        rows = {
            "one": dict(requires=['two[example]; sys_platform == "linux"']),
            "two": dict(version="1", requires=['three; extra == "example"']),
            "three": dict(version="1", requires=[]),
        }
        self.assertEqual(
            release.edges(rows, "linux"),
            {"one": {"two"}, "two": {"three"}, "three": set()},
        )
        self.assertFalse(any(release.edges(rows, "darwin").values()))

    def test_source_notices_are_not_wheel_declarations(self):
        rows = {}
        app = {"notices": {}}
        for name, (
            version,
            declared,
            filename,
            checksum,
            *_,
        ) in release.SOURCE_NOTICES.items():
            rows[name] = dict(version=version, declared=declared, notices={})
            app["notices"]["mavris/LICENSES/" + filename] = checksum
        release.attach_source_notices(rows, app)
        self.assertEqual(rows["yara-python"]["declared"], "Apache-2.0")
        self.assertEqual(rows["yara-python"]["source_notice"]["terms"], "BSD-3-Clause")
        for name, package in rows.items():
            self.assertEqual(package["notices"], {})
            info = package["source_notice"]
            self.assertEqual(
                release.notice_properties(package)["mavris:notice:external:sha256"],
                info["sha256"],
            )
            for field in ("version", "declared"):
                with self.assertRaises(RuntimeError):
                    release.attach_source_notices(
                        {**rows, name: {**package, field: "unexpected"}}, app
                    )
            key = "mavris/" + info["path"]
            for replacement in (None, "0" * 64):
                notices = dict(app["notices"])
                notices.pop(key)
                if replacement:
                    notices[key] = replacement
                with self.assertRaises(RuntimeError):
                    release.attach_source_notices(rows, {"notices": notices})
        with patch.object(release, "digest", return_value="0" * 64):
            with self.assertRaises(RuntimeError):
                release.attach_source_notices(rows, app)

    def test_notice_review_is_scoped_and_digest_bound(self):
        for name, row in release.NOTICE_REVIEW.items():
            member = row["path"]
            for checksum in row["sha256"]:
                evidence = release.notice_evidence(
                    name, row["version"], {member: checksum}
                )
                self.assertEqual(evidence["sha256"], checksum)
                self.assertEqual(evidence["identifiers"], row["identifiers"])
            for version, notices in (
                ("other", {member: checksum}),
                (row["version"], {}),
                (row["version"], {member: "0" * 64}),
                (row["version"], {"other": checksum}),
            ):
                with self.assertRaises(RuntimeError):
                    release.notice_evidence(name, version, notices)
        self.assertIsNone(release.notice_evidence("unreviewed", "1", {}))
        row = release.NOTICE_REVIEW["python-dateutil"]
        e = release.notice_evidence(
            "python-dateutil", row["version"], {row["path"]: row["sha256"][0]}
        )
        props = release.notice_properties(dict(notice_evidence=e))
        self.assertEqual(props["mavris:notice:identifiers"], "Apache-2.0, BSD-3-Clause")
        self.assertNotIn("declared", e)

    def test_no_license_inference_from_classifiers(self):
        self.assertIsNone(
            release.declaration(
                {"Classifier": "License :: OSI Approved :: BSD License"}
            )
        )
        self.assertIsNone(release.declaration({"License": "Dual License"}))
        self.assertEqual(
            release.declaration({"License-Expression": "MIT OR Apache-2.0"}),
            "MIT OR Apache-2.0",
        )


if __name__ == "__main__":
    unittest.main()
