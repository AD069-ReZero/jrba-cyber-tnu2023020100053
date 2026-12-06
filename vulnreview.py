# AI-assisted (ChatGPT); student verification pending.
import sys
from pathlib import Path
from sec_utils import roundup,cvss_severity
from triage import write_csv
VALID={'AV':'NALP','AC':'LH','PR':'NLH','UI':'NR','S':'UC','C':'HLN','I':'HLN','A':'HLN'}
def parse_vector(vector):
    parts=vector.split('/')
    if parts[0]!='CVSS:3.1': raise ValueError('CVSS version must be 3.1')
    d={}
    for part in parts[1:]:
        k,sep,v=part.partition(':')
        if not sep or k not in VALID or v not in VALID[k] or len(v)!=1 or k in d: raise ValueError('Invalid metric: '+part)
        d[k]=v
    if d.keys()!=VALID.keys(): raise ValueError('Missing metric')
    return d
def cvss31_base_score(vector):
    d=parse_vector(vector); changed=d['S']=='C'; impact_weights={'H':.56,'L':.22,'N':0}; c,i,a=(impact_weights[d[k]] for k in 'CIA'); iss=1-(1-c)*(1-i)*(1-a)
    impact=7.52*(iss-.029)-3.25*(iss-.02)**15 if changed else 6.42*iss
    av={'N':.85,'A':.62,'L':.55,'P':.2}[d['AV']]; ac={'L':.77,'H':.44}[d['AC']]; pr={'N':.85,'L':.68 if changed else .62,'H':.5 if changed else .27}[d['PR']]; ui={'N':.85,'R':.62}[d['UI']]
    return 0.0 if impact<=0 else roundup(min(10,(1.08 if changed else 1)*(impact+8.22*av*ac*pr*ui)))
def parse_sshd_config(text):
    d={}
    for line in text.splitlines():
        line=line.split('#',1)[0].strip(); p=line.split(None,1)
        if len(p)==2: d.setdefault(p[0].lower(),p[1])
    return d
def nginx_directives(text):
    rows=[]
    for line in text.splitlines():
        line=line.split('#',1)[0].strip()
        if line.endswith(';'):
            p=line[:-1].split(None,1)
            if len(p)==2: rows.append(tuple(p))
    return rows
def finding(id,asset,setting,found,recommended,vector):
    vector='CVSS:3.1/'+vector; score=cvss31_base_score(vector); return dict(id=id,asset=asset,setting=setting,found=found,recommended=recommended,vector=vector,score=score,severity=cvss_severity(score))
def audit_sshd(text):
    d=parse_sshd_config(text); out=[]
    checks=[('SSH-1','permitrootlogin','prohibit-password',lambda v:v not in ('no','prohibit-password'),'no','AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'),('SSH-2','passwordauthentication','yes',lambda v:v!='no','no (keys only)','AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'),('SSH-3','maxauthtries','6',lambda v:int(v)>4,'4 or less','AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'),('SSH-4','permitemptypasswords','no',lambda v:v!='no','no','AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),('SSH-5','x11forwarding','no',lambda v:v!='no','no','AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N'),('SSH-6','allowusers','',lambda v:not v,'AllowUsers with the named admin accounts','AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L')]
    for id,k,default,weak,rec,vec in checks:
        if weak(d.get(k,default).lower()): out.append(finding(id,'sshd',k,d.get(k,'(not set)'),rec,vec))
    return out
def audit_nginx(text):
    rows=nginx_directives(text); out=[]
    def vals(k): return [v for n,v in rows if n==k]
    def add(id,k,found,rec,vec): out.append(finding(id,'nginx',k,found,rec,vec))
    if 'on' in vals('autoindex'): add('WEB-1','autoindex','on','off (never list folders)','AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')
    v=vals('server_tokens')
    if not v or v[0]!='off': add('WEB-2','server_tokens',v[0] if v else '(not set = on)','off','AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N')
    if not vals('limit_req'): add('WEB-3','limit_req','(not set)','limit_req on /api/login','AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N')
    for v in vals('ssl_protocols'):
        if set(v.split())&{'TLSv1','TLSv1.1'}: add('WEB-4','ssl_protocols',v,'TLSv1.2 TLSv1.3','AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N'); break
    if not any(v.startswith('Strict-Transport-Security') for v in vals('add_header')): add('WEB-5','add_header Strict-Transport-Security','(not set)','max-age=31536000','AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N')
    return out
def risk_register(sshd_text,nginx_text):
    rows=audit_sshd(sshd_text)+audit_nginx(nginx_text)+[finding('APP-1','shop web app','/search?q=','<script> is sent back in the page (200)','encode output; add a Content-Security-Policy','AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'),finding('APP-2','shop web app','/product?id=','SQL text in id gives HTTP 500','parameterised SQL queries; validate id as a number','AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')]
    return sorted(rows,key=lambda r:(-r['score'],r['id']))
def write_register(rows,path='out/risk_register.csv'): return write_csv(rows,path,['id','asset','setting','found','recommended','vector','score','severity'])
def main(argv=None):
    rows=risk_register(Path('config/sshd_config').read_text(),Path('config/nginx.conf').read_text()); print(f"Findings: {len(rows)} ("+', '.join(f'{s} {sum(r["severity"]==s for r in rows)}' for s in ['Critical','High','Medium','Low'])+')')
    for r in rows[:3]: print(f"  {r['id']} {r['setting']} = {r['found']}: {r['score']} {r['severity']}")
    write_register(rows); return 0
if __name__=='__main__': sys.exit(main())
