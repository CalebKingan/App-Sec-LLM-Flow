from enum import Enum
from dataclasses import dataclass
from functools import wraps
from flask import request, g, abort

class Role(str, Enum):
    USER = 'user'
    MODERATOR = 'moderator'
    ADMIN = 'admin'
    SYSTEM = 'system'

@dataclass(frozen=True)
class Principal:
    id: int
    role: Role
    scopes: frozenset = frozenset()

# Synthetic credentials for this local fixture only.
TOKENS = {
    'alice-demo': Principal(1, Role.USER),
    'bob-demo': Principal(2, Role.USER),
    'mod-demo': Principal(3, Role.MODERATOR),
    'admin-demo': Principal(4, Role.ADMIN),
    'worker-demo': Principal(5, Role.SYSTEM, frozenset({'maintenance:read'})),
    'backup-demo': Principal(6, Role.SYSTEM, frozenset({'maintenance:read', 'maintenance:write'})),
}

def load_principal():
    header = request.headers.get('Authorization', '')
    g.principal = TOKENS.get(header[7:]) if header.startswith('Bearer ') else None

def authenticated():
    if g.principal is None:
        abort(401)
    return g.principal

def require_roles(*roles):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if authenticated().role not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate

def require_scope(scope):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            p = authenticated()
            if p.role != Role.SYSTEM or scope not in p.scopes:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate
