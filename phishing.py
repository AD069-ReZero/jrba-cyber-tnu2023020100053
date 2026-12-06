# AI-assisted (ChatGPT); student verification pending.
import re,sys,glob
from email.parser import BytesParser
from email.policy import default
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from sec_utils import url_domain,levenshtein,defang,sha256_hex
from triage import write_csv
TRUSTED='sembaruthi.example'; BRAND='sembaruthi'
def load_email(path):
    with open(path,'rb') as f: return BytesParser(policy=default).parse(f)
def auth_results(msg):
    text=' '.join(str(x) for x in msg.get_all('Authentication-Results',[])); out={}
    for k in ('spf','dkim','dmarc'):
        m=re.search(r'\b'+k+r'\s*=\s*([\w-]+)',text,re.I); out[k]=m[1].lower() if m else 'none'
    return out
def sender_domains(msg):
    out={}
    for k,h in [('from','From'),('return_path','Return-Path'),('reply_to','Reply-To')]:
        addr=parseaddr(str(msg.get(h,'')))[1]; out[k]=addr.rsplit('@',1)[-1].lower() if '@' in addr else None
    return out
def body_texts(msg):
    return [(p.get_content_type(),p.get_content()) for p in msg.walk() if p.get_content_type() in ('text/plain','text/html') and not p.get_filename() and p.get_content_disposition()!='attachment']
def extract_urls(msg): return sorted({u.rstrip('.,)') for _,t in body_texts(msg) for u in re.findall(r'https?://[^\s\"\'<>]+',t,re.I)})
class Links(HTMLParser):
    def __init__(self): super().__init__(); self.href=None; self.text=[]; self.rows=[]
    def handle_starttag(self,tag,attrs):
        if tag=='a': self.href=dict(attrs).get('href'); self.text=[]
    def handle_data(self,data):
        if self.href is not None: self.text.append(data)
    def handle_endtag(self,tag):
        if tag=='a' and self.href is not None:
            text=''.join(self.text).strip()
            if text.lower().startswith('http') and url_domain(text)!=url_domain(self.href): self.rows.append((text,self.href))
            self.href=None
def link_mismatches(msg):
    out=[]
    for typ,text in body_texts(msg):
        if typ=='text/html': p=Links(); p.feed(text); out.extend(p.rows)
    return out
def attachments(msg):
    rows=[]
    for p in msg.walk():
        if p.get_filename():
            data=p.get_payload(decode=True) or b''; rows.append(dict(filename=p.get_filename(),size=len(data),sha256=sha256_hex(data)))
    return rows
def originating_ip(msg):
    received=msg.get_all('Received',[]); m=re.search(r'\[([^\]]+)\]',str(received[-1])) if received else None; return m[1] if m else None
def registered(domain): return '.'.join(domain.lower().rstrip('.').split('.')[-2:]) if domain else ''
def is_lookalike(domain):
    d=registered(domain); return bool(d and d!=TRUSTED and any(levenshtein(p,BRAND)<=2 for p in d.split('.')[0].split('-')))
def score_email(msg):
    a=auth_results(msg); d=sender_domains(msg); urls=extract_urls(msg); subject=str(msg.get('Subject','')).lower(); body=' '.join(t for _,t in body_texts(msg)).lower()
    checks=[(a['spf']!='pass',2,'SPF not pass'),(a['dkim']!='pass',1,'DKIM not pass'),(a['dmarc']=='fail',2,'DMARC fail'),(d['reply_to'] and d['reply_to']!=d['from'],2,'Reply-To differs'),(d['return_path'] and d['return_path']!=d['from'],1,'Return-Path differs'),(is_lookalike(d['from']),3,'From look-alike domain'),(bool(link_mismatches(msg)),3,'Link destination mismatch'),(any(is_lookalike(url_domain(u)) for u in urls),2,'URL look-alike domain'),(any(u.lower().startswith('http://') for u in urls),1,'Unencrypted HTTP link'),(any(x['filename'].lower().endswith(('.html','.htm','.exe','.js','.zip','.iso','.scr','.vbs')) for x in attachments(msg)),2,'Risky attachment type'),(any(w in subject for w in ('urgent','suspend','overdue','immediately','verify','won','winner','prize','gift','today','confidential')),1,'Urgency or lure in subject'),(any(w in body for w in ('bank transfer','wire transfer','gift card','upi')),2,'Payment request')]
    return sum(n for ok,n,_ in checks if ok),[r for ok,_,r in checks if ok]
def verdict(score): return 'phishing' if score>=6 else 'suspicious' if score>=3 else 'clean'
def analyse(path):
    m=load_email(path); score,reasons=score_email(m); return {'file':Path(path).name,'from':str(m.get('From','')),'subject':str(m.get('Subject','')),'auth':auth_results(m),'score':score,'verdict':verdict(score),'reasons':reasons}
def iocs(path):
    m=load_email(path); name=Path(path).name; urls=extract_urls(m); domains=set(sender_domains(m).values())|{url_domain(u) for u in urls}; rows=[]; ip=originating_ip(m)
    if ip: rows.append(('ip',defang(ip),name))
    rows.extend(('domain',defang(d),name) for d in sorted(d for d in domains if d and registered(d)!=TRUSTED))
    rows.extend(('url',defang(u),name) for u in urls if registered(url_domain(u))!=TRUSTED)
    rows.extend(('sha256',x['sha256'],name) for x in attachments(m)); return rows
def write_iocs(rows,path='out/iocs.csv'): return write_csv([dict(zip(('type','value','source'),r)) for r in rows],path,['type','value','source'])
def main(argv=None):
    rows=[]
    for p in sorted(glob.glob('data/emails/*.eml')):
        r=analyse(p); print(f"{r['file']}: score {r['score']} -> {r['verdict']} ("+' '.join(f'{k}={v}' for k,v in r['auth'].items())+')')
        if r['verdict']=='phishing': rows.extend(iocs(p))
    print(f'IOCs: {len(rows)} saved to {write_iocs(rows)}'); return 0
if __name__=='__main__': sys.exit(main())
