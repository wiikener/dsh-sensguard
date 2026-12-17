
import json, subprocess, sys, os, hashlib
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
cfg = json.loads((BASE/'python/config.example.json').read_text('utf-8'))
Path('/tmp/test_names.txt').write_text('# test\n张三\n', 'utf-8')
for t in cfg['types']:
    if t['name'] == 'PERSON_NAME':
        t['enabled'] = True
        t['dictionary_file'] = '/tmp/test_names.txt'
cfg_path = '/tmp/sg_test_config.json'
Path(cfg_path).write_text(json.dumps(cfg, ensure_ascii=False), 'utf-8')

p = subprocess.Popen([sys.executable, str(BASE/'python/bridge.py'), cfg_path],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

def call(obj):
    p.stdin.write(json.dumps(obj, ensure_ascii=False) + '\n'); p.stdin.flush()
    return json.loads(p.stdout.readline())

raw = '联系人张三，电话13800138000，身份证110101199003071234。'
r1 = call({'id': 1, 'op': 'before_send', 'text': raw})
masked = r1['result']['text']
sid = r1['result']['session_id']
print('MASKED_OK', masked != raw, 'names_hit', 'PERSON_NAME' in masked, 'phone_hit', 'PHONE_CN' in masked)
print('LEAK_IN_MASKED', ('13800138000' in masked) or ('张三' in masked))

out = '/tmp/sg_restored.txt'
r2 = call({'id': 2, 'op': 'after_receive', 'text': masked, 'session_id': sid,
           'expect_ids': r1['result']['ids'], 'output_path': out})
res = r2['result']
print('RESTORE_STATUS', res.get('status'), 'count', res.get('restored_count'))
print('RESP_HAS_TEXT', 'text' in res, 'withheld', res.get('text_withheld'))
s = json.dumps(res, ensure_ascii=False)
print('LEAK_IN_RESPONSE', ('13800138000' in s) or ('张三' in s))
body = Path(out).read_text('utf-8')
print('FILE_EQUALS_ORIGINAL', body == raw, 'bytes', res.get('bytes'), 'sha_ok', hashlib.sha256(body.encode()).hexdigest() == res.get('sha256'))
p.stdin.close(); p.wait(timeout=5)
