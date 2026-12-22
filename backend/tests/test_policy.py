import pytest

from app.policy import Rejected, public_address, target


@pytest.mark.parametrize("value", [
    "", "//example.com", "https:///example.com", "file:///etc", "ftp://example.com",
    "http://user:secret@example.com", "https://@example.com", "https://example.com:80",
    "http://example.com:443", "example.com:8080", "example.com:", "example.com.",
    "localhost", "a.localhost", "server.local", "metadata.google.internal", "host.home.arpa",
    "127.0.0.1", "127.1", "2130706433", "0x7f000001", "http://[::1]",
    "http://[::ffff:127.0.0.1]", "https://169.254.169.254", "https://%31.example",
    "bad..com", "-bad.com", "host_name.com", "https://example.com\\@other.test",
    "https://example.com/\r\nX:1", "https://example.com/a b", "a" * 64 + ".com",
])
def test_invalid_target(value):
    with pytest.raises(Rejected):
        target(value)


@pytest.mark.parametrize("value", [
    "0.0.0.0", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.100.100.200",
    "127.0.0.1", "169.254.169.254", "168.63.129.16", "192.0.0.8", "198.18.0.1",
    "192.0.2.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1%12",
    "fc00::1", "fd00:ec2::254", "::ffff:8.8.8.8", "ff02::1", "2001:db8::1",
    "2002:7f00:1::", "64:ff9b::7f00:1", "3fff::1", "invalid",
])
def test_restricted_answer(value):
    with pytest.raises(Rejected):
        public_address(value)


def test_valid_targets():
    assert str(target("http://Example.com:80/a")) == "http://example.com/a"
    assert str(target("https://example.com:443/")) == "https://example.com/"
    assert public_address("2606:4700:4700::1111") == "2606:4700:4700::1111"
    assert public_address("93.184.216.34") == "93.184.216.34"
