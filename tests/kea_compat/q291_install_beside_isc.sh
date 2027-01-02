#!/bin/bash
# (Q291, row RK) The Kea host helper's `install-package` beside ISC's packages, with REAL apt and dpkg, on a bare Ubuntu image.
# Run by the job "install-beside-isc" of .github/workflows/kea-compat.yml, once for each Ubuntu release Jen supports:
#   docker run --rm -v "$PWD":/src:ro ubuntu:<release> bash /src/tests/kea_compat/q291_install_beside_isc.sh
# ISC's kea-dhcp4 is installed from ISC's repository; the tree's helper is asked to install kea-dhcp6. It must install `isc-kea-dhcp6` at the version
# of the installed `isc-kea-common`, remove nothing, change the version of nothing and leave kea-dhcp4's file where it is. The control is the line the
# helper ran up to build 27, asked of the same apt as a dry run: it must be a line that would NOT have gone well here (apt 2 gives up, apt 3 removes
# ISC's Kea), or this job measured nothing. No daemon is started: the image has no init, and ISC's packages start none.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
REPO="${1:-kea-3-0}"
. /etc/os-release
T="$(mktemp -d)"

apt-get update -q > "$T/update0.log"
apt-get install -y -q --no-install-recommends ca-certificates curl gnupg python3 > "$T/tools.log"
curl -fsSL "https://dl.cloudsmith.io/public/isc/$REPO/gpg.key" | gpg --dearmor -o /usr/share/keyrings/isc-kea.gpg
echo "deb [signed-by=/usr/share/keyrings/isc-kea.gpg] https://dl.cloudsmith.io/public/isc/$REPO/deb/ubuntu $VERSION_CODENAME main" > /etc/apt/sources.list.d/isc-kea.list
apt-get update -q > "$T/update1.log"
apt-get install -y -q isc-kea-dhcp4 > "$T/kea4.log"

snap() { dpkg-query -W -f '${Package}\t${Status}\t${Version}\n' | sort; }
snap > "$T/before.txt"
VERSION="$(dpkg-query -W -f '${Version}' isc-kea-common)"
echo "Ubuntu $VERSION_ID, apt $(apt-get --version | head -n 1 | cut -d' ' -f2), ISC $REPO: isc-kea-dhcp4 and isc-kea-common $VERSION"

# the control: the line of helper builds up to 27, as a dry run (nothing is changed by it)
OLD=0
apt-get -s install -y kea-dhcp6-server > "$T/old.txt" 2>&1 || OLD=$?
REMOVED="$(grep -c '^Remv isc-kea' "$T/old.txt" || true)"
echo "control: 'apt-get -s install -y kea-dhcp6-server' exits $OLD and would remove $REMOVED of ISC's packages"
if [ "$OLD" = 0 ] && [ "$REMOVED" = 0 ]; then
  echo "FAILED: the old line would have installed beside ISC's packages here, so this job proves nothing about the new one"
  cat "$T/old.txt"
  exit 1
fi

install -o root -g root -m 0755 /src/jen-kea-helper /usr/local/sbin/jen-kea-helper
ask() { echo '{"service": "dhcp6"}' | /usr/local/sbin/jen-kea-helper install-package > "$1" 2> "$1.err" || true; }
ask "$T/reply1.json"
snap > "$T/after.txt"
HISTORY1="$(wc -l < /var/log/apt/history.log)"
ask "$T/reply2.json"
HISTORY2="$(wc -l < /var/log/apt/history.log)"

python3 - "$T" "$VERSION" "$HISTORY1" "$HISTORY2" <<'PY'
import json
import os
import sys

t, version, history1, history2 = sys.argv[1:5]


def reply(name):
    with open(os.path.join(t, name), encoding="utf-8") as f:
        return json.loads(f.read().strip().splitlines()[-1])


def table(name):
    with open(os.path.join(t, name), encoding="utf-8") as f:
        rows = [line.rstrip("\n").split("\t") for line in f if line.strip()]
    return {r[0]: (r[1], r[2]) for r in rows}


first, second = reply("reply1.json"), reply("reply2.json")
before, after = table("before.txt"), table("after.txt")
print("the helper (build %s) said: %s; %s" % (first.get("helper_build"), first.get("result"), " ".join(str(first.get("detail")).split())))
problems = []
if (first.get("ok"), first.get("result")) != (True, "installed"):
    problems.append("the first answer is not `installed`: %r" % (first,))
if (first.get("family"), first.get("package"), first.get("version")) != ("isc", "isc-kea-dhcp6", version):
    problems.append("it did not ask for isc-kea-dhcp6 at %s: %r" % (version, [first.get(k) for k in ("family", "package", "version")]))
gone = sorted(name for name, (status, _v) in before.items() if status.endswith("ok installed") and not after.get(name, ("", ""))[0].endswith("ok installed"))
changed = sorted(name for name, (status, v) in before.items() if status.endswith("ok installed") and name in after and after[name][1] != v)
if gone:
    problems.append("packages that were installed are not installed any more: %s" % ", ".join(gone))
if changed:
    problems.append("packages changed their version: %s" % ", ".join(changed))
if after.get("isc-kea-dhcp6") != ("install ok installed", version):
    problems.append("dpkg does not hold isc-kea-dhcp6 at %s: %r" % (version, after.get("isc-kea-dhcp6")))
if after.get("isc-kea-common") != ("install ok installed", version) or after.get("isc-kea-dhcp4") != ("install ok installed", version):
    problems.append("isc-kea-common or isc-kea-dhcp4 is not as it was: %r %r" % (after.get("isc-kea-common"), after.get("isc-kea-dhcp4")))
for name in ("kea-common", "kea-dhcp6-server", "kea-dhcp4-server"):
    if after.get(name, ("", ""))[0].endswith("ok installed"):
        problems.append("the distribution's %s is installed" % name)
for binary in ("/usr/sbin/kea-dhcp4", "/usr/sbin/kea-dhcp6"):
    if not os.path.exists(binary):
        problems.append("%s is not there" % binary)
if (second.get("ok"), second.get("result")) != (True, "already-installed"):
    problems.append("asked a second time, the answer is not `already-installed`: %r" % (second,))
if history1 != history2:
    problems.append("the second ask ran apt (its history grew from %s to %s lines)" % (history1, history2))
for line in problems:
    print("FAILED: " + line)
if not problems:
    new = sorted(name for name, (status, _v) in after.items() if status.endswith("ok installed") and not before.get(name, ("", ""))[0].endswith("ok installed"))
    print("OK: installed %s; nothing removed, no version changed, kea-dhcp4's file is there; a second ask ran nothing" % ", ".join(new))
sys.exit(1 if problems else 0)
PY
