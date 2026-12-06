# AI-assisted (ChatGPT); student verification pending.
import pytest
import detections
import phishing
import sec_utils
import triage
import vulnreview
from datetime import datetime, timedelta
from pathlib import Path

@pytest.fixture(scope='module')
def auth():
    return triage.load_auth()

def test_auth_log_has_failed_logins(auth):
    assert sum(e['event']=='failed' for e in auth)==162

def test_defang_every_dot():
    assert sec_utils.defang('http://a.b.example/x')=='hxxp://a[.]b[.]example/x'

def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')==9.8

def test_lookalike_domain():
    assert phishing.is_lookalike('sembaruthl.example') is True

# ---- Additional AI-assisted tests ----
def test_syslog_single_digit():
    assert sec_utils.parse_syslog_ts('Nov  8 02:10:03',2026)==datetime(2026,11,8,2,10,3)
def test_private_ip():
    assert not sec_utils.is_private_ip('100.64.0.1')
    assert sec_utils.is_private_ip('172.31.5.1')
    assert not sec_utils.is_private_ip('109.0.0.1')
def test_entropy():
    assert sec_utils.shannon_entropy('ab')==1.0
    assert sec_utils.shannon_entropy('abcd')==2.0
    assert sec_utils.shannon_entropy('')==0.0
def test_roundup():
    assert [sec_utils.roundup(x) for x in (4.02,4.,7.51,4.000000001)]==[4.1,4.,7.6,4.]
def test_severity_boundary():
    assert sec_utils.cvss_severity(8.9)=='High'
    assert sec_utils.cvss_severity(9.0)=='Critical'
def test_invalid_user():
    e=triage.parse_auth_line('Nov  8 02:10:03 host sshd[123]: Failed password for invalid user admin from 203.0.113.45 port 12345 ssh2')
    assert (e['invalid_user'],e['user'],e['port'])==(True,'admin',12345)
def test_unknown_line():
    assert triage.parse_auth_line('not a log') is None
def test_access_dash_size():
    e=triage.parse_access_line('192.0.2.1 - - [17/Nov/2026:22:19:31 +0530] "GET / HTTP/1.1" 304 - "-" "test"')
    assert e['size']==0 and e['status']==304
def test_summary(auth):
    assert len(auth)==231 and triage.auth_summary(auth)['failed_ips']==32
def test_compromised(auth):
    assert [e['user'] for e in triage.compromised_logins(auth)]==['backup','support']
def test_timeline(tmp_path,auth):
    rows=triage.incident_timeline(auth,triage.load_access(),['203.0.113.45','203.0.113.77']); p=tmp_path/'nested'/'timeline.csv'
    triage.write_timeline(rows,p)
    assert len(rows)==11 and len(p.read_text().splitlines())==12
def test_window_boundary():
    t=datetime(2026,1,1); assert detections.max_in_window([t+timedelta(seconds=301),t,t+timedelta(minutes=5)],5)==2
    assert detections.max_in_window([],5)==0
def test_evaluate():
    assert detections.evaluate(['a','b'],['b','c'])==dict(tp=1,fp=1,fn=1,precision=.5,recall=.5)
def test_alert_counts(auth):
    assert len(detections.run_all(auth,triage.load_access()))==19
    assert detections.threshold_table(auth,detections.load_truth()['brute_force'])[2]['precision']==1.0
def test_mail_scores():
    assert [phishing.analyse(f'data/emails/mail{i}.eml')['score'] for i in range(1,5)]==[20,0,4,6]
def test_trusted_subdomain():
    assert not phishing.is_lookalike('shop.sembaruthi.example')
def test_attachment():
    a=phishing.attachments(phishing.load_email('data/emails/mail1.eml'))[0]; assert a['size']==435 and len(a['sha256'])==64
def test_bad_vector():
    with pytest.raises(ValueError): vulnreview.parse_vector('CVSS:3.1/AV:N')
def test_cvss_roundup():
    assert vulnreview.cvss31_base_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N')==6.5
def test_first_sshd_value():
    assert vulnreview.parse_sshd_config('PasswordAuthentication yes\nPasswordAuthentication no')['passwordauthentication']=='yes'
def test_safe_ssh():
    assert vulnreview.audit_sshd('PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 4\nPermitEmptyPasswords no\nX11Forwarding no\nAllowUsers admin')==[]
def test_register():
    r=vulnreview.risk_register(Path('config/sshd_config').read_text(),Path('config/nginx.conf').read_text()); assert len(r)==12 and r[0]['score']==9.8
