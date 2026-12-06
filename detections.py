# AI-assisted (ChatGPT); student verification pending.
from collections import defaultdict
from datetime import timedelta
from urllib.parse import unquote
import csv,sys,triage
RULES={'SSH_BRUTE_FORCE':('T1110.001','high'),'SSH_PASSWORD_SPRAY':('T1110.003','medium'),'LOGIN_AFTER_BRUTE_FORCE':('T1078','critical'),'NEW_LOCAL_ACCOUNT':('T1136.001','high'),'WEB_CREDENTIAL_STUFFING':('T1110.004','high'),'WEB_ATTACK_PATTERN':('T1190','high')}
WEB_PATTERNS=['../','/etc/passwd',"' or '1'='1",'union select','<script','/.env','/.git/','/wp-admin','/wp-login','/backup/']
def max_in_window(times,minutes):
    times=sorted(times); left=best=0
    for right,t in enumerate(times):
        while t-times[left]>timedelta(minutes=minutes): left+=1
        best=max(best,right-left+1)
    return best

def alert(rule,ip,user,first,last,count):
    technique,severity=RULES[rule]; return dict(rule=rule,technique=technique,severity=severity,ip=ip,user=user,first=first,last=last,count=count)
def groups(events):
    g=defaultdict(list)
    for e in events: g[e['ip']].append(e)
    return sorted(g.items())
def grouped_alert(rule,ip,rows,count=None):
    times=[e['ts'] for e in rows]; return alert(rule,ip,None,min(times),max(times),len(rows) if count is None else count)
def detect_bruteforce(events,threshold=10,minutes=5):
    return [grouped_alert('SSH_BRUTE_FORCE',ip,r) for ip,r in groups(e for e in events if e['event']=='failed' and e['ip']) if max_in_window([e['ts'] for e in r],minutes)>=threshold]
def detect_password_spray(events,min_users=10,minutes=60):
    out=[]
    for ip,r in groups(e for e in events if e['event']=='failed' and e['ip']):
        if any(len({e['user'] for e in r if start['ts']<=e['ts']<=start['ts']+timedelta(minutes=minutes)})>=min_users for start in r): out.append(grouped_alert('SSH_PASSWORD_SPRAY',ip,r,len({e['user'] for e in r})))
    return out
def detect_login_after_bruteforce(events,min_failures=5):
    return [alert('LOGIN_AFTER_BRUTE_FORCE',e['ip'],e['user'],e['ts'],e['ts'],e['failures_before']) for e in triage.compromised_logins(events,min_failures)]
def detect_new_account(events):
    return [alert('NEW_LOCAL_ACCOUNT',None,e['user'],e['ts'],e['ts'],1) for e in events if e['event']=='new_user']
def login(e,status): return e['method']=='POST' and e['path']=='/api/login' and e['status']==status
def detect_credential_stuffing(requests,threshold=10,minutes=10):
    return [grouped_alert('WEB_CREDENTIAL_STUFFING',ip,r) for ip,r in groups(e for e in requests if login(e,401)) if max_in_window([e['ts'] for e in r],minutes)>=threshold]
def stuffing_successes(requests,ips):
    return sorted((e['ts'],e['ip']) for e in requests if e['ip'] in ips and login(e,200))
def is_attack_path(path): return any(p in unquote(path).lower() for p in WEB_PATTERNS)
def detect_web_attacks(requests): return [grouped_alert('WEB_ATTACK_PATTERN',ip,r) for ip,r in groups(e for e in requests if is_attack_path(e['path']))]
def run_all(auth_events,web_requests):
    rows=detect_bruteforce(auth_events)+detect_password_spray(auth_events)+detect_login_after_bruteforce(auth_events)+detect_new_account(auth_events)+detect_credential_stuffing(web_requests)+detect_web_attacks(web_requests)
    return sorted(rows,key=lambda e:(e['first'],e['rule']))
def load_truth(path='data/ground_truth.csv'):
    out=defaultdict(set)
    with open(path,newline='',encoding='utf-8') as f:
        for r in csv.DictReader(f): out[r['activity']].add(r['ip'])
    return dict(out)
def evaluate(alert_ips,truth_ips):
    a,t=set(alert_ips),set(truth_ips); tp=len(a&t); fp=len(a-t); fn=len(t-a)
    return dict(tp=tp,fp=fp,fn=fn,precision=round(tp/(tp+fp),2) if tp+fp else 0.0,recall=round(tp/(tp+fn),2) if tp+fn else 0.0)
def threshold_table(events,truth_ips,thresholds=(3,5,10,20)):
    return [dict(threshold=t,**evaluate([e['ip'] for e in detect_bruteforce(events,t)],truth_ips)) for t in thresholds]
def write_alerts(alerts,path='out/alerts.csv'): return triage.write_csv(alerts,path,['first','last','rule','technique','severity','ip','user','count'])
def main(argv=None):
    a,w=triage.load_auth(),triage.load_access(); rows=run_all(a,w); truth=load_truth(); print(f'Alerts: {len(rows)}')
    for name,(tech,_) in RULES.items():
        r=[e for e in rows if e['rule']==name]; names=[e['user'] if name in ('LOGIN_AFTER_BRUTE_FORCE','NEW_LOCAL_ACCOUNT') else e['ip'] for e in r]; print(f'  {name} ({tech}): {len(r)}'+(' - '+', '.join(names) if 0<len(r)<=2 else ''))
    print('Brute-force threshold (5 min): TP FP FN precision recall')
    for r in threshold_table(a,truth['brute_force']): print('   {threshold}: {tp} {fp} {fn} {precision:.2f} {recall:.2f}'.format(**r))
    ips={e['ip'] for e in rows if e['rule']=='WEB_CREDENTIAL_STUFFING'}; r=evaluate(ips,truth['credential_stuffing']); s=stuffing_successes(w,ips); print(f"Credential stuffing: {len(ips)} IPs (precision {r['precision']:.2f}, recall {r['recall']:.2f}), {len(s)} logins succeeded: "+', '.join(ip for _,ip in s)); print('Saved '+write_alerts(rows)); return 0
if __name__=='__main__': sys.exit(main())
