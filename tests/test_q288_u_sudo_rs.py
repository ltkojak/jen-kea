"""Q288 lane U (for lane H): a Kea host on Ubuntu 26.04 answers with sudo-rs, whose refusals are worded differently from sudo's. A refusal of
`sudo -n jen-kea-helper` is a host WITHOUT a callable helper (`HelperMissing`, so the legacy fallback answers), on either sudo. Every line below was captured
on Ubuntu 26.04.1 with sudo-rs 0.2.13 and sudo.ws 1.9.17p2."""

import pytest

from jen.services import kea_host

H = "/usr/local/sbin/jen-kea-helper"

#: two lines of the documented legacy grant carry a `*` inside an argument, which sudo-rs does not read: three lines of stderr each, before anything else
UNREAD = "\n".join(
    f"/etc/sudoers.d/jen-kea:{n}:29: wildcards are not allowed in command arguments\njen ALL=(root) NOPASSWD: {what}\n                            ^^^^^"
    for n, what in ((4, "/usr/bin/systemctl * kea-dhcp6-server"), (5, "/usr/bin/tail -200 /var/log/kea/*"))
)

REFUSALS = [
    "sudo: I'm sorry jen. I'm afraid I can't do that",
    "sudo: interactive authentication is required",
    f"sudo: '{H}': command not found",
    "sudo: a password is required",
    f"sudo: {H}: command not found",
    UNREAD + "\nsudo: I'm sorry jen. I'm afraid I can't do that",
    UNREAD + "\nsudo: interactive authentication is required",
]


@pytest.mark.parametrize("err", REFUSALS)
def test_a_refusal_of_either_sudo_is_a_host_with_no_callable_helper(err):
    assert kea_host._looks_missing(err) is True


@pytest.mark.parametrize(
    "err",
    [
        "Traceback (most recent call last):\n  File \"x\", line 1\nFileNotFoundError: [Errno 2] No such file or directory: '/etc/kea/x'",
        UNREAD,
        "sudo: unable to resolve host kea1",
        "",
    ],
)
def test_a_helper_that_ran_is_not_missing(err):
    """The control of Q174: a helper that RAN and failed is never read as not installed, nor are sudo-rs's notes about a file it half reads."""
    assert kea_host._looks_missing(err) is False
