from flask import abort
from .auth import Role
from .store import docs

def get_document(doc_id):
    if doc_id not in docs:
        abort(404)
    return docs[doc_id]

def can_read(principal, doc):
    return doc['public'] or (principal is not None and (
        principal.role in (Role.MODERATOR, Role.ADMIN) or
        (principal.role == Role.USER and principal.id == doc['owner'])))

def read_document(principal, doc_id):
    doc = get_document(doc_id)
    if not can_read(principal, doc):
        abort(403)
    return doc

def edit_document(principal, doc_id, title):
    doc = get_document(doc_id)
    if principal.role != Role.USER or principal.id != doc['owner']:
        abort(403)
    doc['title'] = title
    return doc

def review_document(principal, doc_id):
    if principal.role not in (Role.MODERATOR, Role.ADMIN):
        abort(403)
    doc = get_document(doc_id)
    doc['flagged'] = False
    return doc
