from copy import deepcopy

INITIAL = {1: {'id': 1, 'owner': 1, 'title': 'Alice notes', 'body': 'Synthetic private data A', 'public': False, 'flagged': True},
           2: {'id': 2, 'owner': 2, 'title': 'Bob notes', 'body': 'Synthetic private data B', 'public': False, 'flagged': False},
           3: {'id': 3, 'owner': 2, 'title': 'Welcome', 'body': 'Public sample', 'public': True, 'flagged': False}}

def reset():
    docs.clear(); docs.update(deepcopy(INITIAL))
    settings.clear(); settings.update({'registration': True})
    users.clear(); users.update({1: True, 2: True, 3: True, 4: True})

docs = {}; settings = {}; users = {}
reset()
