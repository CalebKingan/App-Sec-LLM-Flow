# Local authorization reachability

`src/authorization.py` supplies the AST resolver used by `map_sink_trust()` in
`src/flow.py`. Analysis reads source; it does not import or execute the target
application. Existing file, sink, permission, scope-holder and authorization
candidate discovery remains available.

For each sink, the mapper selects the innermost containing function and follows
its preceding statements and enclosing branches. A branch that exits through
`return`, `raise`, a recognized imported terminator (Flask/Werkzeug `abort`,
`sys.exit`, `os._exit`), or a locally declared `NoReturn`/`Never` function cannot
continue to the sink. The continuing path therefore requires the negation of
that branch's condition. An unknown call is not assumed to terminate.

Equality, inequality, membership, non-membership, identity and ordered comparisons
are supported, together with `and`, `or`, `not`, and chained comparisons. Optional
guards remain optional: `if enabled: if denied: return` produces
`not enabled OR not denied`, rather than an unconditional permission requirement.

## Output

`access_requirements` is the authoritative boolean tree. For example,
`if p.role != Role.USER or p.id != record.owner: return` produces the equivalent of:

```json
{
  "operator": "AND",
  "operands": [
    {"kind": "role", "subject": "p.role", "operator": "IN", "roles": ["Role.USER"]},
    {"kind": "condition", "operator": "EQ", "left": "p.id", "right": "record.owner"}
  ]
}
```

The actual output also includes source file, line, original condition and branch
evidence. `NOT_IN` represents excluded roles; these never become allowed roles.
Role identifiers must normalize unambiguously to the trust map.

`trust_layers`, `excluded_roles`, `required_scopes`, and `authentication_required`
summarize mandatory constraints. `role_constraints` retains the checked subject:
constraints on an actor and a target are not assumed to concern the same identity.
Explicit writes separate earlier role observations from later checks. The tree
retains conditions that apply to only some paths even when the summary is empty.
`additional_conditions` and `unresolved_restrictions` provide supporting detail;
neither list replaces the relationships in the tree.

`scope_associated_roles` and `scope_role_associations` remain observations about
scope holders. They do not add enforced role requirements. A scope decorator can
independently enforce a role; that requirement needs its own source evidence.

`resolved_by` identifies decorator and inline resolution. JSON and console
statistics distinguish decorator role resolution, inline guard resolution,
scope-associated roles, authentication-only requirements, conditional access,
unresolved restrictions, absent local checks, unreachable sinks and errors.
These categories can overlap.

## Decorators and the LLM

Simple decorator factories are verified by locating the returned wrapper,
binding arguments, and resolving the guards before its single forwarded call.
The import must agree with the source file. Cached LLM authorization rules are
retained under `supplementary_authorization_rules`; their role and authentication
claims do not establish requirements by themselves.

The main pipeline discovers source candidates and reads cached model rules.
It no longer invokes whole-function LLM classification for sink resolution.
The earlier LLM discovery functions remain callable for explicit discovery work.
Existing permission discovery still runs if its cache is absent.

Only unsupported condition expressions trigger the optional sink-resolution LLM
fallback. It receives the condition, the relevant branch and the sink line, not
the whole function. Python validates its evidence and category. An advisory label
does not establish the semantics of an unfamiliar predicate, so its permission
requirements remain unresolved. Passing `llm=None` performs fully offline mapping.

## Current boundaries

Complex exception handling, loop control flow, assertions, deferred execution,
and context-manager suppression remain unresolved where their effect cannot be
proved locally. Calls can have side effects; this is not a general Python state
or alias analysis. Custom decorators, dynamic role names, and opaque predicates
are not assigned speculative trust layers. Role summaries do not establish that
an identity originated from a trusted authentication system.

`NO_LOCAL_CHECK` means no supported local conditional/decorator requirement was
established; it is not proof of public access. Resolving authorization predicates,
direct authentication calls, middleware, and cross-function trust propagation
are subsequent stages. In particular, the direct `authenticated()` call in `me()`
is outside this stage, while `read_document()` keeps its predicate unresolved.

Run the regression suite with:

```powershell
.venv/Scripts/python.exe -m unittest discover -s tests -v
```
