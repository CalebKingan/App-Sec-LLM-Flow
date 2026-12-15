import ast
import io
import json
import tempfile
import textwrap
import unittest
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import Mock

from src import flow
from src.authorization import (
    FALSE, TRUE, mapping_statistics,
)


PROJECT = Path(__file__).resolve().parents[1]
ROLES = {"Role.ADMIN", "Role.MODERATOR", "Role.USER", "Role.SYSTEM"}


class InlineAuthorizationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def analyze(self, body, header="from flask import abort", llm=None, rules=None):
        source = header + "\n\n" + textwrap.dedent(body)
        path = self.directory / "fixture.py"
        path.write_text(source, encoding="utf-8")
        tree = ast.parse(source)
        matches = [(str(path), node.lineno, ast.get_source_segment(source, node))
                   for node in ast.walk(tree) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Name) and node.func.id == "sink"]
        trust_map = {"trust_layers": [{"name": name} for name in sorted(ROLES)]}
        with chdir(self.directory), redirect_stdout(io.StringIO()):
            result = flow.map_sink_trust(llm, matches, rules or {}, trust_map)
        self.assertFalse([item.get("error") for item in result if "error" in item])
        self.assertEqual(json.loads((self.directory / "sink_trust_map.json").read_text())["sinks"], result)
        return result

    def test_trustlab_inline_guards_resolve_without_llm(self):
        files = [PROJECT / "test/trustlab/routes.py", PROJECT / "test/trustlab/services.py"]
        matches = []
        for path in files:
            source = path.read_text()
            for function in ast.parse(source).body:
                if isinstance(function, ast.FunctionDef) and function.name in {
                    "disable", "edit_document", "review_document",
                }:
                    for node in ast.walk(function):
                        if isinstance(node, ast.Call) and ast.unparse(node.func).startswith("subprocess."):
                            matches.append((str(path), node.lineno, ast.get_source_segment(source, node)))
        llm = Mock()
        with chdir(self.directory), redirect_stdout(io.StringIO()):
            results = flow.map_sink_trust(llm, matches, {}, {
                "trust_layers": [{"name": role} for role in ROLES],
            })
        llm.call.assert_not_called()
        sinks = {item["function"]: item for item in results}
        self.assertEqual(sinks["disable"]["trust_layers"], ["Role.ADMIN"])
        edit = sinks["edit_document"]
        self.assertEqual(edit["trust_layers"], ["Role.USER"])
        self.assertEqual(edit["access_requirements"]["operator"], "AND")
        self.assertEqual(edit["additional_conditions"][0]["expression"], "principal.id == doc['owner']")
        self.assertEqual(sinks["review_document"]["trust_layers"], ["Role.ADMIN", "Role.MODERATOR"])
        for sink in sinks.values():
            self.assertEqual(sink["resolved_by"], ["inline_guard"])
            self.assertEqual(sink["resolution"], "deterministic_local")
            self.assertFalse(sink["unresolved_restrictions"])
            self.assertTrue(sink["evidence"])
        self.assertEqual(mapping_statistics(results)["inline_guard_resolution"], 3)

    def test_denied_role_is_never_listed_as_permitted(self):
        result, = self.analyze('''
            def operation(p):
                if p.role == Role.SYSTEM:
                    abort(403)
                sink()
        ''')
        self.assertEqual(result["trust_layers"], [])
        self.assertEqual(result["excluded_roles"], ["Role.SYSTEM"])
        self.assertEqual(result["access_requirements"]["operator"], "NOT_IN")

    def test_negation_preserves_role_and_ownership(self):
        result, = self.analyze('''
            def operation(p, record):
                if not (p.role == Role.USER and p.id == record.owner):
                    raise PermissionError()
                sink()
        ''')
        self.assertEqual(result["trust_layers"], ["Role.USER"])
        self.assertEqual(result["access_requirements"]["operator"], "AND")
        self.assertEqual(result["additional_conditions"][0]["operator"], "EQ")

    def test_disjunctive_access_does_not_require_a_role_on_every_path(self):
        result, = self.analyze('''
            def operation(p, document):
                if p.role != Role.ADMIN and not document.public:
                    return
                sink()
        ''')
        self.assertEqual(result["access_requirements"]["operator"], "OR")
        self.assertEqual(result["trust_layers"], [])
        self.assertEqual(result["restriction_type"], "CONDITIONAL")

    def test_optional_guard_is_not_unconditionally_enforced(self):
        result, = self.analyze('''
            def operation(p, enabled):
                if enabled:
                    if p.role != Role.ADMIN:
                        abort(403)
                sink()
        ''')
        self.assertEqual(result["trust_layers"], [])
        self.assertEqual(result["access_requirements"]["operator"], "OR")

    def test_positive_branch_else_and_return_paths(self):
        results = self.analyze('''
            def grant(p):
                if p.role in (Role.ADMIN, Role.MODERATOR):
                    sink()
                else:
                    return
            def deny_branch(p):
                if p.role == Role.SYSTEM:
                    return
                else:
                    sink()
        ''')
        self.assertEqual(results[0]["trust_layers"], ["Role.ADMIN", "Role.MODERATOR"])
        self.assertEqual(results[1]["excluded_roles"], ["Role.SYSTEM"])

    def test_checks_after_sink_and_nested_functions_do_not_guard_it(self):
        result, = self.analyze('''
            def operation(p):
                def unused():
                    if p.role != Role.ADMIN:
                        abort(403)
                sink()
                if p.role != Role.USER:
                    abort(403)
        ''')
        self.assertEqual(result["access_requirements"], TRUE)
        self.assertEqual(result["restriction_type"], "NO_LOCAL_CHECK")

    def test_each_sink_has_its_own_preceding_guards(self):
        first, second = self.analyze('''
            def operation(p):
                sink()
                if p.role != Role.ADMIN:
                    abort(403)
                sink()
        ''')
        self.assertEqual(first["trust_layers"], [])
        self.assertEqual(second["trust_layers"], ["Role.ADMIN"])

    def test_caught_exceptions_and_context_suppression_do_not_prove_guards(self):
        results = self.analyze('''
            def caught(p):
                try:
                    if p.role != Role.ADMIN:
                        abort(403)
                except Exception:
                    pass
                sink()
            def suppressed(p):
                with suppress(Exception):
                    if p.role != Role.ADMIN:
                        raise PermissionError()
                sink()
        ''')
        for result in results:
            self.assertEqual(result["trust_layers"], [])
            self.assertTrue(result["unresolved_restrictions"])

    def test_sink_in_finally_is_not_protected_by_try_guard(self):
        result, = self.analyze('''
            def operation(p):
                try:
                    if p.role != Role.ADMIN:
                        return
                finally:
                    sink()
        ''')
        self.assertEqual(result["trust_layers"], [])
        self.assertTrue(result["unresolved_restrictions"])

    def test_imported_terminator_alias_and_declared_noreturn(self):
        results = self.analyze('''
            def first(p):
                if p.role != Role.USER:
                    reject(403)
                sink()
            def second(p):
                if p.role != Role.ADMIN:
                    stop()
                sink()
        ''', header='''from flask import abort as reject
from typing import NoReturn
def stop() -> NoReturn:
    raise PermissionError()
''')
        self.assertEqual(results[0]["trust_layers"], ["Role.USER"])
        self.assertEqual(results[1]["trust_layers"], ["Role.ADMIN"])

    def test_shadowed_abort_and_unknown_calls_do_not_establish_termination(self):
        result, = self.analyze('''
            def operation(p, abort):
                if p.role != Role.ADMIN:
                    abort(403)
                sink()
        ''')
        self.assertEqual(result["trust_layers"], [])
        self.assertTrue(result["unresolved_restrictions"])

    def test_role_aliases_strings_and_unknown_identifiers(self):
        results = self.analyze('''
            def aliased(p):
                if p.role != Access.ADMIN:
                    return
                sink()
            def string_role(p):
                if p.role != "user":
                    return
                sink()
            def unknown(p):
                if p.role != Role.MISSING:
                    return
                sink()
        ''', header="from identities import Role as Access")
        self.assertEqual(results[0]["trust_layers"], ["Role.ADMIN"])
        self.assertEqual(results[1]["trust_layers"], ["Role.USER"])
        self.assertEqual(results[2]["trust_layers"], [])
        self.assertTrue(results[2]["unresolved_restrictions"])

    def test_authentication_presence_and_scope_requirements(self):
        result, = self.analyze('''
            def operation(p):
                if p is None or "maintenance:read" not in p.scopes:
                    abort(403)
                sink()
        ''')
        self.assertTrue(result["authentication_required"])
        self.assertEqual(result["required_scopes"], ["maintenance:read"])
        self.assertEqual(result["access_requirements"]["operator"], "AND")

    def test_unreachable_sink_after_unconditional_return(self):
        result, = self.analyze('''
            def operation():
                return
                sink()
        ''')
        self.assertEqual(result["access_requirements"], FALSE)
        self.assertEqual(result["restriction_type"], "UNREACHABLE")

    def test_predicate_fallback_is_narrow_and_cannot_invent_roles(self):
        llm = Mock()
        llm.call.return_value = json.dumps({"category": "authorization", "evidence": "not can_read(p, record)",
                                           "roles": ["Role.ADMIN"]})
        result, = self.analyze('''
            def operation(p, record):
                unrelated_secret = "do not include this in the prompt"
                if not can_read(p, record):
                    abort(403)
                sink()
        ''', llm=llm)
        llm.call.assert_called_once()
        prompt = llm.call.call_args.args[0]
        self.assertIn("not can_read(p, record)", prompt)
        self.assertNotIn("unrelated_secret", prompt)
        self.assertNotIn("def operation", prompt)
        self.assertEqual(result["trust_layers"], [])
        self.assertTrue(result["unresolved_restrictions"])
        self.assertTrue(result["unresolved_restrictions"][0]["supplementary_classification"]["validated"])

    def test_fallback_rejects_invented_evidence(self):
        llm = Mock()
        llm.call.return_value = json.dumps({"category": "authorization", "evidence": "invented guard"})
        result, = self.analyze('''
            def operation(p):
                if not may_enter(p):
                    return
                sink()
        ''', llm=llm)
        self.assertFalse(result["unresolved_restrictions"][0]["supplementary_classification"]["validated"])

    def test_llm_decorator_claims_without_source_are_not_enforced(self):
        result, = self.analyze('''
            @mystery(Role.ADMIN)
            def operation():
                sink()
        ''', rules={"mystery": {"roles_from_arguments": True, "authentication_required": True}})
        self.assertEqual(result["trust_layers"], [])
        self.assertIsNone(result["authentication_required"])
        self.assertTrue(result["unresolved_restrictions"])

    def test_decorator_and_inline_requirements_are_combined(self):
        header = '''from flask import abort
def allowed(*roles):
    def decorate(fn):
        def wrapped(*args, **kwargs):
            if current.role not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate
'''
        result, = self.analyze('''
            @allowed(Role.ADMIN, Role.USER)
            def operation(p, record):
                if p.role != Role.USER or p.id != record.owner:
                    return
                sink()
        ''', header=header, rules={"allowed": {"required_roles": ["Role.SYSTEM"]}})
        # No identity propagation equates current with the p argument yet.
        self.assertEqual(result["trust_layers"], ["Role.ADMIN", "Role.USER"])
        self.assertEqual(result["decorator_roles"], ["Role.ADMIN", "Role.USER"])
        self.assertEqual(result["inline_roles"], ["Role.USER"])
        self.assertEqual(result["resolved_by"], ["decorator", "inline_guard"])
        self.assertEqual(result["access_requirements"]["operator"], "AND")

    def test_different_principals_do_not_create_a_false_role_conflict(self):
        result, = self.analyze('''
            def operation(actor, target):
                if actor.role != Role.ADMIN or target.role != Role.USER:
                    return
                sink()
        ''')
        self.assertEqual(result["trust_layers"], ["Role.ADMIN", "Role.USER"])
        self.assertNotIn("role_conflict", result)
        self.assertEqual(result["role_constraints"]["actor.role"]["allowed_roles"], ["Role.ADMIN"])
        self.assertEqual(result["role_constraints"]["target.role"]["allowed_roles"], ["Role.USER"])

    def test_conflicting_guards_for_same_subject_make_sink_unreachable(self):
        result, = self.analyze('''
            def operation(p):
                if p.role != Role.ADMIN:
                    return
                if p.role == Role.ADMIN:
                    return
                sink()
        ''')
        self.assertTrue(result["role_conflict"])
        self.assertEqual(result["restriction_type"], "UNREACHABLE")

    def test_equality_to_a_tuple_is_not_role_membership(self):
        result, = self.analyze('''
            def operation(p):
                if p.role != (Role.ADMIN, Role.USER):
                    return
                sink()
        ''')
        self.assertEqual(result["trust_layers"], [])
        self.assertTrue(result["unresolved_restrictions"])

    def test_authentication_only_requirement(self):
        result, = self.analyze('''
            def operation(identity):
                if identity is None:
                    abort(401)
                sink()
        ''')
        self.assertTrue(result["authentication_required"])
        self.assertEqual(result["restriction_type"], "AUTHENTICATED")
        self.assertEqual(mapping_statistics([result])["authentication_only"], 1)

    def test_sys_exit_requires_a_real_unshadowed_binding(self):
        results = self.analyze('''
            def genuine(p):
                if p.role != Role.ADMIN:
                    sys.exit(1)
                sink()
            def shadowed(p, sys):
                if p.role != Role.ADMIN:
                    sys.exit(1)
                sink()
        ''', header="import sys")
        self.assertEqual(results[0]["trust_layers"], ["Role.ADMIN"])
        self.assertEqual(results[1]["trust_layers"], [])

    def test_wrapper_that_calls_target_before_guard_is_not_verified(self):
        header = '''from flask import abort
def allowed(*roles):
    def decorate(fn):
        def wrapped(*args, **kwargs):
            if bypass:
                return fn(*args, **kwargs)
            if current.role not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate
'''
        result, = self.analyze('''
            @allowed(Role.ADMIN)
            def operation():
                sink()
        ''', header=header, rules={"allowed": {"roles_from_arguments": True}})
        self.assertEqual(result["trust_layers"], [])
        self.assertTrue(result["unresolved_restrictions"])

    def test_deferred_lambda_does_not_inherit_creation_guards(self):
        result, = self.analyze('''
            def operation(p):
                if p.role != Role.ADMIN:
                    return
                return lambda: sink()
        ''')
        self.assertEqual(result["trust_layers"], [])
        self.assertTrue(result["unresolved_restrictions"])

    def test_role_reassignment_does_not_create_a_false_conflict(self):
        result, = self.analyze('''
            def operation(p):
                if p.role != Role.ADMIN:
                    return
                p.role = Role.USER
                if p.role != Role.USER:
                    return
                sink()
        ''')
        self.assertNotIn("role_conflict", result)
        self.assertEqual(result["trust_layers"], ["Role.ADMIN", "Role.USER"])
        self.assertEqual(len(result["role_constraints"]), 2)

    def test_evidence_includes_exit_after_an_audit_operation(self):
        result, = self.analyze('''
            def operation(p):
                if p.role != Role.ADMIN:
                    audit("denied")
                    raise PermissionError()
                sink()
        ''')
        self.assertEqual(result["trust_layers"], ["Role.ADMIN"])
        self.assertIn("raise PermissionError()", result["evidence"][0]["branch"]["code"])


if __name__ == "__main__":
    unittest.main()
