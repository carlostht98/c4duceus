import ipaddress

import pytest

from c4duceus.cli import main
from c4duceus.core.scope import Scope, ScopeError, classify_target
from c4duceus.modules.fingerprint import _cpe23
from c4duceus.modules.portscan import parse_nmap_xml

SCOPE_YAML = """
authorization: {confirmed: true, client: ACME}
in_scope:
  domains: [acme.com]
  networks: [10.0.0.0/30]
out_of_scope:
  domains: [pay.acme.com]
  networks: [10.0.0.2/32]
"""


@pytest.fixture
def scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE_YAML)
    return Scope.from_yaml(p)


def test_scope_domains(scope):
    assert scope.host_in_scope("acme.com")
    assert scope.host_in_scope("www.acme.com")
    assert not scope.host_in_scope("pay.acme.com")
    assert not scope.host_in_scope("api.pay.acme.com")
    assert not scope.host_in_scope("evilacme.com")
    assert not scope.host_in_scope("www.acme.com", ["10.0.0.2"])  # resolve para IP excluído


def test_scope_networks(scope):
    assert scope.ip_targets() == ["10.0.0.1"]   # .2 excluído, /30 tem .1 e .2 como hosts
    assert not scope.host_in_scope("10.0.1.1")


def test_scope_requires_confirmation(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text("authorization: {confirmed: false}\nin_scope: {domains: [a.com]}")
    with pytest.raises(ScopeError):
        Scope.from_yaml(p)


def test_single_target_size_limit():
    with pytest.raises(ScopeError):
        Scope.single_target("10.0.0.0/16")
    assert Scope.single_target("10.0.0.0/24").networks == [ipaddress.ip_network("10.0.0.0/24")]


def test_classify():
    assert classify_target("https://Exemplo.com.br/x")[1] == "exemplo.com.br"
    assert classify_target("192.168.0.1")[0] == "network"
    with pytest.raises(ScopeError):
        classify_target("localhost")


def test_cli_requires_authorization(monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert main(["scan", "10.0.0.1"]) == 3


def test_cli_rejects_out_of_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE_YAML)
    assert main(["scan", "10.0.0.2", "--scope", str(p), "-y"]) == 2
    assert main(["scan", "8.8.8.8", "--scope", str(p), "-y"]) == 2


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd"
version="2.4.49"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service></port>
<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>"""


def test_parse_nmap():
    r = parse_nmap_xml(NMAP_XML)["10.0.0.1"]
    assert r[80]["product"] == "Apache httpd" and r[80]["state"] == "open"
    assert r[22]["state"] == "closed"


def test_cpe23():
    assert _cpe23("cpe:/a:apache:http_server:2.4.49", None) == "cpe:2.3:a:apache:http_server:2.4.49"
    assert _cpe23("cpe:/a:openbsd:openssh", "8.2p1 Ubuntu") == "cpe:2.3:a:openbsd:openssh:8.2p1"


def test_cli_scope_from_args():
    s = Scope.from_cli(["acme.com", "10.0.0.0/30"], ["pay.acme.com", "10.0.0.2"])
    assert s.contains_target("10.0.0.1")
    assert not s.contains_target("10.0.0.2")
    assert not s.host_in_scope("pay.acme.com")
    with pytest.raises(ScopeError):
        Scope.from_cli(["10.0.0.0/16"])


def test_cli_host_shortcut_needs_confirmation(monkeypatch):
    # sem TTY e sem --i-have-authorization, não roda
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert main(["--host", "10.0.0.1"]) == 3


def test_cli_target_in_exclude_rejected():
    assert main(["--host", "10.0.0.2", "--exclude", "10.0.0.2", "--i-have-authorization"]) == 2


def test_cli_no_target():
    assert main(["scan"]) == 2
