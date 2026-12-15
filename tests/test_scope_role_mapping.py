import io
import json
import tempfile
import textwrap
import unittest
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from src import flow


PROJECT = Path(__file__).resolve().parents[1]


class ScopeRoleMappingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def source_file(self, source):
        path = self.directory / "fixture.py"
        path.write_text(textwrap.dedent(source), encoding="utf-8")
        return path

    def test_trustlab_scope_holders_have_source_evidence(self):
        auth = PROJECT / "test" / "trustlab" / "auth.py"
        associations = flow.discover_scope_role_associations([auth, auth])

        self.assertEqual(set(associations), {"maintenance:read", "maintenance:write"})
        for scope, count in (("maintenance:read", 2), ("maintenance:write", 1)):
            entry = associations[scope]
            self.assertEqual(entry["associated_roles"], ["Role.SYSTEM"])
            self.assertEqual(len(entry["association_evidence"]), count)
            for evidence in entry["association_evidence"]:
                self.assertEqual(evidence["file"], str(auth))
                self.assertIn(scope, evidence["code"])
                self.assertEqual(evidence["role"], "Role.SYSTEM")
                self.assertGreater(evidence["line"], 0)

    def test_keyword_and_dataclass_field_order_without_executing_code(self):
        path = self.source_file('''
            from dataclasses import dataclass
            raise AssertionError("The analyzer must not execute this module")

            @dataclass
            class Identity:
                scopes: tuple
                role: object
                id: int

            first = Identity(("shared", "shared"), Role.USER, 1)
            second = Identity(["shared", "admin"], role=Role.ADMIN, id=2)
            third = external.Identity(role=Role.SYSTEM, scopes=set({"system"}))
        ''')
        associations = flow.discover_scope_role_associations([path])
        self.assertEqual(associations["shared"]["associated_roles"], ["Role.ADMIN", "Role.USER"])
        self.assertEqual(len(associations["shared"]["association_evidence"]), 2)
        self.assertEqual(associations["system"]["associated_roles"], ["Role.SYSTEM"])

    def test_dynamic_or_ambiguous_arguments_are_not_guessed(self):
        path = self.source_file('''
            unknown = ImportedIdentity(1, Role.ADMIN, {"positional"})
            dynamic = Identity(role=Role.USER, scopes=load_scopes())
            partial = Identity(role=Role.USER, scopes={"partial", dynamic_scope})
            scalar = Identity(role=Role.USER, scopes="not-a-collection")
            unpacked = Identity(role=Role.USER, scopes={"unpacked"}, **extra)
            unknown_role = Identity(role=choose_role(), scopes={"dynamic-role"})
            comment = "Identity(role=Role.ADMIN, scopes={'comment'})"
        ''')
        self.assertEqual(flow.discover_scope_role_associations([path]), {})

    def test_special_dataclass_signatures_are_not_assumed(self):
        path = self.source_file('''
            @dataclass
            class Identity:
                id: int = field(init=False)
                role: object
                scopes: tuple

            ambiguous = Identity(1, Role.ADMIN, {"ambiguous"})
            explicit = Identity(role=Role.USER, scopes={"explicit"})
        ''')
        associations = flow.discover_scope_role_associations([path])
        self.assertEqual(set(associations), {"explicit"})

    def test_consolidation_preserves_scope_evidence_and_adds_holder_only_scopes(self):
        path = self.source_file('''
            principal = Identity(role=Role.SYSTEM, scopes={"maintenance:read", "unused"})
            @require_scope("maintenance:read")
            def status():
                pass
            @require_scope("unknown")
            def other():
                pass
        ''')
        findings = [
            {"file": str(path), "line": line, "evidence": code.strip()}
            for line, code in enumerate(path.read_text().splitlines(), 1)
            if "@require_scope" in code
        ]
        permission_file = self.directory / "permission_map.json"
        permission_file.write_text(json.dumps({"findings": findings}), encoding="utf-8")
        with chdir(self.directory), redirect_stdout(io.StringIO()):
            trust_map = flow.consolidate_permissions(input_file=permission_file)

        scopes = {entry["scope"]: entry for entry in trust_map["permission_scopes"]}
        self.assertEqual(scopes["maintenance:read"]["evidence_ids"], [1])
        self.assertEqual(scopes["maintenance:read"]["associated_roles"], ["Role.SYSTEM"])
        self.assertEqual(scopes["unused"]["evidence_ids"], [])
        self.assertEqual(scopes["unknown"]["associated_roles"], [])
        self.assertEqual(scopes["unknown"]["association_evidence"], [])
        self.assertEqual(trust_map["trust_layers"][0]["name"], "Role.SYSTEM")
        saved = json.loads((self.directory / "trust_map.json").read_text())
        self.assertEqual(saved, trust_map)

    def map_fixture_sinks(self, trust_map):
        path = self.source_file('''
            from flask import abort

            def require_scope(scope):
                def decorate(fn):
                    def wrapped(*args, **kwargs):
                        if scope not in current.scopes:
                            abort(403)
                        return fn(*args, **kwargs)
                    return wrapped
                return decorate

            def require_roles(*roles):
                def decorate(fn):
                    def wrapped(*args, **kwargs):
                        if current.role not in roles:
                            abort(403)
                        return fn(*args, **kwargs)
                    return wrapped
                return decorate

            @require_scope("maintenance:read")
            def status():
                subprocess.run(["example"])

            @require_roles(Role.ADMIN)
            @require_scope("maintenance:read")
            def restricted():
                subprocess.run(["example"])

            @require_scope("maintenance:read")
            @require_scope("maintenance:write")
            def both():
                subprocess.run(["example"])

            @require_scope("unknown")
            def unknown():
                subprocess.run(["example"])
        ''')
        rules = {
            "require_scope": {"authentication_required": True, "scope_from_arguments": True},
            "require_roles": {"authentication_required": True, "roles_from_arguments": True},
        }
        llm = Mock()
        with chdir(self.directory), redirect_stdout(io.StringIO()):
            results = flow.map_sink_trust(
                llm, flow.search_file(str(path), "subprocess.run"), rules, trust_map=trust_map,
            )
        llm.call.assert_not_called()
        self.assertEqual(len(results), 4)
        self.assertFalse(any("error" in result for result in results))
        saved = json.loads((self.directory / "sink_trust_map.json").read_text())
        self.assertEqual(saved["sinks"], results)
        return {result["function"]: result for result in results}

    def test_sink_associations_do_not_become_enforced_role_constraints(self):
        trust_map = {
            "trust_layers": [{"name": "Role.ADMIN"}, {"name": "Role.SYSTEM"}],
            "permission_scopes": [
                {"scope": "maintenance:read", "associated_roles": ["Role.SYSTEM"],
                 "association_evidence": [{"role": "Role.SYSTEM", "file": "auth.py", "line": 24}]},
                {"scope": "maintenance:write", "associated_roles": ["Role.ADMIN"]},
            ],
        }
        sinks = self.map_fixture_sinks(trust_map)
        self.assertEqual(sinks["status"]["scope_associated_roles"], ["Role.SYSTEM"])
        self.assertEqual(sinks["status"]["trust_layers"], [])
        self.assertEqual(sinks["status"]["restriction_type"], "SCOPE")
        association = sinks["status"]["scope_role_associations"][0]
        self.assertEqual(association["scope"], "maintenance:read")
        self.assertEqual(association["evidence"][0]["line"], 24)
        self.assertEqual(sinks["restricted"]["trust_layers"], ["Role.ADMIN"])
        self.assertEqual(sinks["restricted"]["scope_associated_roles"], ["Role.SYSTEM"])
        self.assertNotIn("role_conflict", sinks["restricted"])
        self.assertEqual(sinks["both"]["scope_associated_roles"], ["Role.ADMIN", "Role.SYSTEM"])
        self.assertEqual(len(sinks["both"]["scope_role_associations"]), 2)
        self.assertEqual(sinks["unknown"]["scope_associated_roles"], [])

    def test_older_trust_maps_remain_supported(self):
        sinks = self.map_fixture_sinks({"trust_layers": [{"name": "Role.ADMIN"}]})
        self.assertTrue(all(result["scope_associated_roles"] == [] for result in sinks.values()))

    def test_authorization_classification_returns_a_validated_label(self):
        function = {"name": "require_scope", "source": "def require_scope(scope): pass"}
        llm = Mock()
        llm.call.return_value = " DECORATOR\n"
        self.assertEqual(flow.classify_authorization_function(llm, function), "DECORATOR")
        llm.call.assert_called_once()
        llm.call.return_value = "a made-up classification"
        self.assertEqual(flow.classify_authorization_function(llm, function), "UNKNOWN")

    def test_authorization_classification_retries_errors(self):
        function = {"name": "require_scope", "source": "def require_scope(scope): pass"}
        llm = Mock()
        llm.call.side_effect = [RuntimeError("unavailable"), "GUARD"]
        with patch.object(flow.time, "sleep"), redirect_stdout(io.StringIO()):
            self.assertEqual(flow.classify_authorization_function(llm, function), "GUARD")
        self.assertEqual(llm.call.call_count, 2)


if __name__ == "__main__":
    unittest.main()
