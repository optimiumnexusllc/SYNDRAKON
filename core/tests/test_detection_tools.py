"""Chasse Sigma hors-ligne (modificateurs + condition) et conversion SIEM."""
from syndrakon.defense.ruleset import RULES, all_sigma
from syndrakon.detection_tools import parse_events, run_hunt, sigma_convert

_EVENTS = "\n".join([
    '{"Image":"C:\\\\Windows\\\\System32\\\\powershell.exe",'
    '"CommandLine":"powershell -w hidden -enc ABC",'
    '"ParentImage":"C:\\\\Program Files\\\\Office\\\\winword.exe"}',
    '{"Image":"C:\\\\Users\\\\compta\\\\AppData\\\\Local\\\\Temp\\\\svchost.exe",'
    '"CommandLine":"x","ParentImage":"y"}',
    '{"Image":"C:\\\\Windows\\\\System32\\\\svchost.exe",'
    '"CommandLine":"-k netsvcs","ParentImage":"services.exe"}',
])


def test_parse_events_jsonl_and_csv():
    assert len(parse_events(_EVENTS)) == 3
    csv = "a,b\n1,2\n3,4\n"
    rows = parse_events(csv)
    assert rows == [{"a": "1", "b": "2"}, {"a": "3", "b": "4"}]


def test_hunt_flags_malicious_and_excludes_legit():
    res = run_hunt(_EVENTS, all_sigma())
    techs = {a["technique"] for a in res["alerts"]}
    assert "T1059.001" in techs and "T1036.005" in techs
    # le svchost légitime dans System32 ne doit PAS être signalé (filtre)
    assert not any("System32\\svchost" in a["match"] for a in res["alerts"])


def test_convert_opensearch_and_splunk():
    os_q = sigma_convert(RULES["T1059"]["sigma"], "opensearch")[0]
    assert "Image:" in os_q["query"] and "CommandLine:" in os_q["query"]
    sp_q = sigma_convert(RULES["T1059"]["sigma"], "splunk")[0]
    assert 'CommandLine="*-enc*"' in sp_q["query"]


def test_convert_aggregation_returns_note():
    q = sigma_convert(RULES["T1110"]["sigma"], "opensearch")[0]
    assert q["note"] and "agr" in q["note"].lower()
