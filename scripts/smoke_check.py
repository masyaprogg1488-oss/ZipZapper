"""Quick sanity checks without starting the server."""
import compileall
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, ROOT)


def _owns_upload(meta_entry, username, e2ee_required):
  if not meta_entry or not username:
    return False
  owner = meta_entry.get('owner')
  if owner is None:
    if e2ee_required:
      return False
    return bool(meta_entry.get('legacy', True))
  return owner == username


def _owns_note(note, username, e2ee_required):
  if not note or not username:
    return False
  owner = note.get('owner')
  if owner in (None, 'shared'):
    return not e2ee_required
  return owner == username


def main():
  failed = []
  if not compileall.compile_dir(ROOT, quiet=1, maxlevels=0):
    failed.append('compileall')
  for name in ('app.py', 'bootstrap.py'):
    path = os.path.join(ROOT, name)
    if not compileall.compile_file(path, quiet=1):
      failed.append(name)

  assert _owns_upload({'owner': 'alice'}, 'alice', True)
  assert not _owns_upload({'owner': 'bob'}, 'alice', True)
  assert not _owns_upload({'legacy': True}, 'alice', True)
  assert _owns_upload({'legacy': True}, 'alice', False)
  assert _owns_note({'owner': 'alice'}, 'alice', True)
  assert not _owns_note({'owner': 'shared'}, 'alice', True)
  assert _owns_note({'owner': 'shared'}, 'alice', False)

  from bootstrap import is_trusted_client_ip, classify_ip

  assert is_trusted_client_ip('127.0.0.1')
  assert classify_ip('192.168.1.1') in ('lan', 'private', 'public', 'loopback')

  for tpl in ('templates/index.html', 'templates/chat.html', 'templates/login.html'):
    text = open(os.path.join(ROOT, tpl), encoding='utf-8').read()
    if 'decryptMessageE2E' not in text and tpl.endswith('chat.html'):
      failed.append('chat missing decryptMessageE2E')
    if tpl.endswith('chat.html') and text.count('async function decryptE2ELegacy') != 1:
      failed.append('chat decryptE2ELegacy duplicate/missing')

  if failed:
    print('SMOKE FAIL:', ', '.join(failed))
    sys.exit(1)
  print('SMOKE OK')


if __name__ == '__main__':
  main()
