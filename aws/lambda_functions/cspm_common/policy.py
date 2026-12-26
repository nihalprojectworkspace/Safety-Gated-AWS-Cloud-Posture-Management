"""Deliberately bounded policy evaluator. Unknown semantics never authorize a write."""
import copy
import fnmatch
import json
from urllib.parse import unquote


class ReviewRequired(Exception):
    pass


def document(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = json.loads(unquote(value))
    if not isinstance(value, dict):
        raise ReviewRequired('Invalid policy document')
    return value


def many(value):
    return value if isinstance(value, list) else [value]

def equivalent_policy(actual, expected):
    """Compare policies, normalizing AWS singleton Principal representations."""

    def normalize(value):
        result = copy.deepcopy(document(value))

        for statement in many(result.get('Statement', [])):
            if not isinstance(statement, dict):
                raise ReviewRequired('Invalid policy statement')

            principal = statement.get('Principal')

            if isinstance(principal, dict):
                for kind, members in principal.items():
                    if kind not in ('AWS', 'Service', 'Federated'):
                        raise ReviewRequired('Unsupported principal type')

                    if isinstance(members, str):
                        members = [members]

                    if not isinstance(members, list) or not all(
                        isinstance(member, str) for member in members
                    ):
                        raise ReviewRequired('Invalid principal value')

                    principal[kind] = sorted(members)

        return result

    try:
        return normalize(actual) == normalize(expected)
    except ReviewRequired:
        return False


def principals(value):
    if value == '*':
        return [('AWS', '*')]
    if not isinstance(value, dict) or set(value) - {'AWS', 'Service', 'Federated'}:
        raise ReviewRequired('Unsupported Principal')
    result = [(kind, p) for kind, values in value.items() for p in many(values)]
    if any(not isinstance(p, str) for _, p in result):
        raise ReviewRequired('Invalid principal value')
    return result


def restrict_policy(raw, actions, approved, resource=None):
    """Remove unapproved principals only from unconditional, exact-action Allows.

    Unconditional Deny statements are preserved. We subtract a deny only when
    its principal/action/resource fully covers the candidate. Conditions and
    Not* constructs deliberately escalate, including on Deny statements.
    """
    original = document(raw)
    statements = many(original.get('Statement', []))
    if not statements:
        return original, False
    for s in statements:
        if not isinstance(s, dict) or s.get('Effect') not in ('Allow', 'Deny'):
            raise ReviewRequired('Invalid statement')
        if any(k in s for k in ('NotPrincipal', 'NotAction', 'NotResource', 'Condition')):
            raise ReviewRequired('Conditional or Not* policy needs review')
        principals(s.get('Principal'))
        if not s.get('Action') or (resource and not s.get('Resource')):
            raise ReviewRequired('Missing required action/resource')
        if any(not isinstance(a, str) for a in many(s.get('Action', []))):
            raise ReviewRequired('Invalid action')
        if resource and not all(isinstance(r, str) for r in many(s.get('Resource', []))):
            raise ReviewRequired('Invalid resource')

    def relevant(s):
        return [a for a in actions if any(fnmatch.fnmatchcase(a.lower(), p.lower())
                for p in many(s.get('Action', [])))]

    def denied(kind, principal, action, allow):
        for d in statements:
            if d['Effect'] != 'Deny' or action not in relevant(d):
                continue
            dp = principals(d['Principal'])
            if ('AWS', '*') not in dp and (kind, principal) not in dp:
                continue
            if resource:
                # Cover the entire allowed resource set, not just one object.
                dr = many(d.get('Resource', []))
                ar = many(allow.get('Resource', []))
                if '*' not in dr and not all(r in dr for r in ar):
                    continue
            return True
        return False

    corrected, changed = [], False
    for s in statements:
        matches = relevant(s)
        if s['Effect'] == 'Deny' or not matches:
            corrected.append(copy.deepcopy(s))
            continue
        ps = principals(s['Principal'])
        bad = [(k, p) for k, p in ps if p not in approved.get(k, [])
               and not all(denied(k, p, a, s) for a in matches)]
        if not bad:
            corrected.append(copy.deepcopy(s))
            continue
        # Never remove unrelated rights hidden in broad/mixed actions.
        if any(a.lower() not in {x.lower() for x in actions} for a in many(s['Action'])):
            raise ReviewRequired('Broad or mixed action statement cannot be edited narrowly')
        if resource and not all(r in (resource, '*') for r in many(s.get('Resource', []))):
            raise ReviewRequired('Unsupported resource scope')
        kept = [(k, p) for k, p in ps if (k, p) not in bad]
        changed = True
        if kept:
            replacement = copy.deepcopy(s)
            replacement['Principal'] = {k: [p for kind, p in kept if kind == k]
                                        for k in {kind for kind, _ in kept}}
            corrected.append(replacement)
    result = copy.deepcopy(original)
    result['Statement'] = corrected
    return result, changed
