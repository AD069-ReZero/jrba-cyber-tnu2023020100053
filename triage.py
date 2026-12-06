# AI-assisted (ChatGPT); student verification pending.
import re, csv, sys, ipaddress
from datetime import datetime
from collections import Counter
from pathlib import Path
from sec_utils import parse_syslog_ts
HEADER = re.compile(r'^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$')
ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$')
def parse_auth_line(line, year=2026):
    m=HEADER.match(line.rstrip('\r\n'))
    if not m: return None
    ts,host,process,_,message=m.groups()
    r=dict(ts=parse_syslog_ts(ts,year),host=host,process=process,event=None,user=None,ip=None,port=None,method=None,invalid_user=False,command=None)
    if process=='sshd':
        a=re.match(r'(Failed password|Accepted (?:password|publickey)) for (invalid user )?(\S+) from (\S+) port (\d+)\b',message)
        if not a: return None
        kind,invalid,user,ip,port=a.groups()
        r.update(event='failed' if kind.startswith('Failed') else 'accepted',user=user,ip=ip,port=int(port),method=kind.split()[-1],invalid_user=bool(invalid))
    elif process=='sudo':
        a=re.match(r'\s*(\S+)\s*:.*?COMMAND=(.*)$',message)
        if not a: return None
        r.update(event='sudo',user=a[1],command=a[2])
    elif process=='useradd':
        a=re.match(r'new user: name=([^,\s]+)',message)
        if not a: return None
        r.update(event='new_user',user=a[1])
    else: return None
    return r

def load_auth(path='data/auth.log',year=2026):
    with open(path,encoding='utf-8') as f: return [e for line in f if (e:=parse_auth_line(line,year)) is not None]

def parse_access_line(line):
    m=ACCESS.match(line.rstrip('\r\n'))
    if not m: return None
    ip,ts,method,path,status,size,referrer,agent=m.groups()
    return dict(ts=datetime.strptime(ts.split()[0],'%d/%b/%Y:%H:%M:%S'),ip=ip,method=method,path=path,status=int(status),size=0 if size=='-' else int(size),referrer=referrer,agent=agent)

def load_access(path='data/access.log'):
    with open(path,encoding='utf-8') as f: return [e for line in f if (e:=parse_access_line(line)) is not None]

def top(counter,n): return sorted(counter.items(),key=lambda x:(-x[1],x[0]))[:n]
def auth_summary(events):
    failed=[e for e in events if e['event']=='failed']; counts=Counter(e['ip'] for e in failed)
    return dict(failed=len(failed),accepted=sum(e['event']=='accepted' for e in events),invalid_user=sum(e['invalid_user'] for e in failed),failed_ips=len(counts),top_failed_ips=top(counts,5))
def compromised_logins(events,min_failures=5):
    counts=Counter(); rows=[]
    for e in sorted(events,key=lambda e:e['ts']):
        ip=e['ip']
        if not ip or ipaddress.ip_address(ip) in ipaddress.ip_network('10.20.0.0/16'): continue
        if e['event']=='failed': counts[ip]+=1
        elif e['event']=='accepted' and e['method']=='password' and counts[ip]>=min_failures:
            rows.append(dict(ts=e['ts'],ip=ip,user=e['user'],failures_before=counts[ip]))
    return rows

def web_summary(requests):
    c=Counter(e['status'] for e in requests)
    return dict(requests=len(requests),unique_ips=len({e['ip'] for e in requests}),status_counts=dict(sorted(c.items())),client_errors=sum(n for s,n in c.items() if 400<=s<500),server_errors=sum(n for s,n in c.items() if s>=500),top_404_ips=top(Counter(e['ip'] for e in requests if e['status']==404),3))

def incident_timeline(auth_events,web_requests,ips):
    records=[]; ips=set(ips)
    for e in auth_events:
        if e['ip'] in ips or e['event'] in ('sudo','new_user'):
            records.append((e['ts'],'auth',e['ip'] or '-',e['event'],e['command'] if e['event']=='sudo' else e['user']))
    for e in web_requests:
        if e['ip'] in ips: records.append((e['ts'],'web',e['ip'],f"{e['method']} {e['status']}",e['path']))
    rows=[]
    for ts,source,ip,activity,detail in sorted(records,key=lambda r:(r[0],r[1])):
        if rows and (rows[-1]['source'],rows[-1]['ip'],rows[-1]['activity'])==(source,ip,activity):
            rows[-1]['last']=ts; rows[-1]['count']+=1
        else: rows.append(dict(first=ts,last=ts,source=source,ip=ip,activity=activity,count=1,detail=detail))
    return rows

def write_csv(rows,path,fields):
    Path(path).parent.mkdir(parents=True,exist_ok=True)
    with open(path,'w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows({k: '-' if v is None else v for k,v in row.items()} for row in rows)
    return path

def write_timeline(rows,path='out/timeline.csv'):
    return write_csv(rows,path,['first','last','source','ip','activity','count','detail'])
def main(argv=None):
    a=load_auth(); w=load_access(); s=auth_summary(a); t=web_summary(w)
    print(f"Auth events: {len(a)} (failed {s['failed']}, accepted {s['accepted']}, invalid-user tries {s['invalid_user']})")
    print('Top failed IPs: '+', '.join(f'{ip} ({n})' for ip,n in s['top_failed_ips'][:3]))
    for e in compromised_logins(a): print(f"Compromised: {e['user']} from {e['ip']} at {e['ts']} (after {e['failures_before']} failures)")
    print(f"Web requests: {t['requests']} from {t['unique_ips']} IPs; 4xx {t['client_errors']}, 5xx {t['server_errors']}")
    print('Top 404 IP: %s (%s)'%t['top_404_ips'][0]); rows=incident_timeline(a,w,['203.0.113.45','203.0.113.77']); print(f'Timeline: {len(rows)} rows saved to {write_timeline(rows)}'); return 0
if __name__=='__main__': sys.exit(main())
