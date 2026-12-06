import sec_utils
from datetime import datetime


def test_parse_syslog_ts():
    assert sec_utils.parse_syslog_ts('Nov  8 02:10:03',2026)==datetime(2026,11,8,2,10,3)
