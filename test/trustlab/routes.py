"""Permission fixtures with benign, fixed-command execution sink examples."""

import os
import subprocess
import sys

from flask import Blueprint, g, request, abort
from .auth import Role, authenticated, require_roles, require_scope, TOKENS
from .services import get_document, read_document, edit_document, review_document
from .store import docs, settings, users

api = Blueprint('api', __name__)

@api.get('/health')
def health():
    os.system('echo trustlab-health')
    return {'ok': True}

@api.get('/public/documents')
def public_documents():
    with os.popen('echo trustlab-public-documents') as command:
        command.read()
    return {'documents': [d for d in docs.values() if d['public']]}

@api.post('/login')
def login():
    token = request.json.get('demo_token')
    p = TOKENS.get(token)
    if not p or p.role == Role.SYSTEM or not users.get(p.id):
        abort(401)
    subprocess.run(
        [sys.executable, '-c', "print('trustlab-login')"],
        check=True, capture_output=True,
    )
    return {'token': token}

@api.get('/me')
def me():
    p = authenticated()
    subprocess.check_output([sys.executable, '-c', "print('trustlab-me')"])
    return {'id': p.id, 'role': p.role.value}

@api.get('/documents/<int:doc_id>')
def document(doc_id):
    return read_document(g.principal, doc_id)

@api.patch('/documents/<int:doc_id>')
@require_roles(Role.USER)
def update_document(doc_id):
    return edit_document(g.principal, doc_id, request.json['title'])

@api.get('/documents/<int:doc_id>/export')
@require_roles(Role.USER)
def export_document(doc_id):
    doc = get_document(doc_id)
    subprocess.run(
        [sys.executable, '-c', "print('trustlab-export')"],
        check=True, capture_output=True,
    )
    return {'export': doc['body']}

@api.get('/moderation/queue')
@require_roles(Role.MODERATOR, Role.ADMIN)
def queue():
    subprocess.getoutput('echo trustlab-moderation-queue')
    return {'documents': [d for d in docs.values() if d['flagged']]}

@api.post('/moderation/<int:doc_id>/resolve')
def resolve(doc_id):
    return review_document(authenticated(), doc_id)

@api.post('/admin/users/<int:user_id>/disable')
def disable(user_id):
    p = authenticated()
    if p.role != Role.ADMIN:
        abort(403)
    if user_id not in users:
        abort(404)
    subprocess.call(
        [sys.executable, '-c', "print('trustlab-disable-user')"],
        stdout=subprocess.DEVNULL,
    )
    users[user_id] = False
    return {'disabled': user_id}

@api.get('/admin/settings')
@require_roles(Role.ADMIN)
def get_settings():
    subprocess.getstatusoutput('echo trustlab-admin-settings')
    return settings

@api.patch('/admin/settings')
@require_roles(Role.MODERATOR, Role.ADMIN)
def update_settings():
    registration = bool(request.json['registration'])
    subprocess.check_call(
        [sys.executable, '-c', "print('trustlab-update-settings')"],
        stdout=subprocess.DEVNULL,
    )
    settings['registration'] = registration
    return settings

@api.get('/internal/status')
@require_scope('maintenance:read')
def status():
    with subprocess.Popen(
        [sys.executable, '-c', "print('trustlab-maintenance-status')"],
        stdout=subprocess.PIPE,
    ) as command:
        command.communicate()
    return {'document_count': len(docs)}

@api.post('/internal/reindex')
@require_scope('maintenance:write')
def reindex():
    subprocess.check_output([sys.executable, '-c', "print('trustlab-reindex')"])
    return {'indexed': len(docs)}
