import sec_utils
from datetime import datetime


def test_parse_syslog_ts():
    assert sec_utils.parse_syslog_ts('Nov  8 02:10:03',2026)==datetime(2026,11,8,2,10,3)


def test_is_private_ip():
    assert not sec_utils.is_private_ip('100.64.0.1')


def test_defang():
    assert sec_utils.defang('http://a.b.example/x')=='hxxp://a[.]b[.]example/x'


def test_shannon_entropy():
    assert sec_utils.shannon_entropy('abcd')==2.0


def test_roundup():
    assert sec_utils.roundup(4.02)==4.1


def test_cvss_severity():
    assert sec_utils.cvss_severity(9.0)=='Critical'
