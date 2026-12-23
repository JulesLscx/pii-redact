import sys,time,tempfile,statistics as st,random,string
sys.path.insert(0,'.')
from piiredact.config import load_settings
from piiredact.redactor import Redactor
def mk(**c):
    c['language']=['fr','en']; c['vault']={'path':tempfile.mkdtemp()+'/m.db'}
    return Redactor(load_settings(config=c,use_env=False))
def t(f):
    a=time.perf_counter(); f(); return (time.perf_counter()-a)*1000
random.seed(1)
W=lambda n:''.join(random.choices(string.ascii_lowercase,k=n))
doc=' '.join(W(random.randint(2,9)) for _ in range(700))[:4096]
for n in (0,100,1000,5000,6000):
    r=mk()
    vals=[W(7).capitalize()+' '+W(8).capitalize() for _ in range(n)]
    con=r.vault._conn
    for v in vals: r.vault.add_literal('PERSON',v)
    r.redact('warm')
    xs=[t(lambda i=i:r.redact(doc+str(i))) for i in range(10)]
    b=t(lambda:(r.vault.add_literal('PERSON','New Person%d'%n),r.redact('x')))
    miss=sum(v in r.redact('vu '+v+' ici').text for v in vals[:n]) if n>5000 else 0
    print(f'vault={n}: 4KB scan p50 {st.median(xs):.1f} ms, rebuild after 1 new value {b:.0f} ms, leaked known values {miss}')
r=mk(); hist=[doc+str(i) for i in range(100)]
print('history 100x4KB cold',round(t(lambda:[r.redact(h) for h in hist])),'ms')
print('warm',round(t(lambda:[r.redact(h) for h in hist]),2),'ms')
r.redact('mail new@example.fr'); print('after one new value',round(t(lambda:[r.redact(h) for h in hist])),'ms')
for name,s in {'caps':'Aa '*20000,'digits':'1 '*30000,'iban-ish':'FR76'+' ABCD'*10000,'emailish':'a.'*30000,'rue':'1 rue '*10000,'ref':'reference '*6000,'digitsrun':'9'*60000,'scheme':'a'*60000,'scheme2':'a:'*30000}.items():
    r=mk(); print('worst-case',name,len(s)//1000,'KB',round(t(lambda:r.redact(s))),'ms',flush=True)
