#!/bin/bash
# (Q291) The script of docs/troubleshooting.md that puts ISC's Kea back after an Install of 7.4.3 or earlier removed it, run as the page prints it, with
# REAL apt, dpkg, systemd and Kea. Run by the job "way-back" of .github/workflows/kea-compat.yml, once for each Ubuntu release Jen supports, on a host
# that has Docker:
#   bash tests/kea_compat/q291_way_back.sh <22.04|24.04|26.04>
# One container with systemd gets ISC's kea-dhcp4 and kea-dhcp6 with an operator's files and leases, loses them the way that Install took them away, and is
# saved; each cell starts from that state. What is not run here: the AppArmor step (a container does not see the kernel's profiles; it is run by hand on a
# guest with its own kernel) and a client on the wire (Kea listening, and every running lease in its file, stand in for it).
set -euo pipefail
CELLS="plain links restart_purging restart_installed restart_put_back killed_copy killed_put_back edited_now edited_copy no_repository lock_held offline served_since read_only leases_itself link_to_itself other_answer_cut other_answer_done other_answer_restart other_answer_put_back other_answer_version other_answer_logs root_given refused_gone refused_there refused_cut refused_put_back refused_done refused_logs refused_link unasked_full unasked_command dropin blank down_after_done"

if [ "${1:-}" != inside ]; then
  R="${1:?which Ubuntu release}"; HERE="$(cd "$(dirname "$0")/../.." && pwd)"; I="jen-way-back:$R" N="jen-way-back-${R/./}" D="${WB_DOCKER:-docker}" OK=0
  FLAGS="${WB_FLAGS:---privileged} --cgroupns=private --tmpfs /run --tmpfs /run/lock -v $HERE:/src:ro"
  trap '$D rm -f $N > /dev/null 2>&1 || true; $D rmi -f $I $I-broken > /dev/null 2>&1 || true' EXIT
  printf 'FROM %s\nSTOPSIGNAL SIGRTMIN+3\nRUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q systemd systemd-sysv iproute2 procps kmod ca-certificates curl gnupg python3 perl > /dev/null && rm -f /usr/sbin/policy-rc.d\nCMD ["/sbin/init"]\n' \
    "${WB_BASE:-ubuntu:$R}" | $D build -q -t "$I" - > /dev/null
  start() { $D rm -f "$N" > /dev/null 2>&1 || true; $D run -d --name "$N" $FLAGS "$1" /sbin/init > /dev/null; up; }
  up() { for _ in $(seq 60); do case "$($D exec "$N" systemctl is-system-running 2> /dev/null || true)" in running|degraded) return;; esac; sleep 1; done; echo "systemd does not come up"; exit 1; }
  inside() { local how=""; [[ "$1" != read_only && "$1" != unasked_full ]] || how=--privileged  # those cells mount
    $D exec $how "$N" bash /src/tests/kea_compat/q291_way_back.sh inside "$@"; }
  start "$I"; inside prepare; $D stop -t 20 "$N" > /dev/null; $D commit "$N" "$I-broken" > /dev/null
  for c in $CELLS; do
    start "$I-broken"; said=0; inside "$c" || said=$?
    if [ "$said" = 9 ]; then $D restart -t 20 "$N" > /dev/null; up; said=0; inside "$c" again || said=$?; fi
    if [ "$said" = 0 ]; then echo "CELL $R $c: OK"; OK=$((OK + 1)); else echo "CELL $R $c: FAILED"; fi
  done
  echo "$OK of $(wc -w <<< "$CELLS") cells on Ubuntu $R"; [ "$OK" = "$(wc -w <<< "$CELLS")" ]; exit
fi

export DEBIAN_FRONTEND=noninteractive LC_ALL=C; . /etc/os-release; CELL="$2" AGAIN="${3:-}"; T=/var/tmp/wb; mkdir -p $T; W=/root/kea-way-back.sh
bad() { echo "  $CELL: $*"; sed 's/^/    | /' $T/said 2> /dev/null | tail -n 30; exit 1; }
records() { for d in /etc/kea /var/lib/kea; do echo "$d $(readlink $d || true)"; ( cd $d/ 2> /dev/null && find . -printf '%p %y %l %u:%g %m\n' | grep -vE 'dpkg-new|dpkg-dist|kea-leases|kea-ctrl|dhcp-ddns|keactrl|radius' | sort ) || echo "$d is not there"; done
  ( cd /etc/kea/ && find -L . -type f -print0 | sort -z | xargs -0 sha256sum | grep -vE 'dpkg-new|dpkg-dist|kea-ctrl|dhcp-ddns|keactrl|radius' )
  python3 -c 'import os
for top in ("/etc/kea", "/var/lib/kea"):
    for d, _, names in os.walk(top, followlinks=True):
        for p in (os.path.join(d, n) for n in names):
            if os.path.exists(p):
                print(*(f"{p} {a} {os.getxattr(p, a).hex()}" for a in sorted(os.listxattr(p))), sep="\n", end="")'; }
serves() { [ "$(ss -Hlun 'sport = :67' | wc -l)" -gt 0 ] && [ "$(ss -Hlun 'sport = :547' | wc -l)" -gt 0 ] && pgrep -x kea-dhcp4 > /dev/null && pgrep -x kea-dhcp6 > /dev/null; }
go() { RC=0; bash "${1:-$W}" go "${@:2}" > $T/said 2>&1 < /dev/null || RC=$?; }
stopped() { [ "$RC" = 1 ] && grep -q "^STOPPED: .*$1" $T/said || bad "no stop with: $1"; }
over() { [ "$RC" = 0 ] && grep -q '^DONE' $T/said || bad "not DONE"; sleep 3; serves || bad "DONE, and Kea does not listen"
  for n in 4 6; do grep -v '^address,' $T/leases$n | while IFS= read -r l; do grep -qF "${l%%,*}," /var/lib/kea/kea-leases$n.csv || echo "$l"; done; done | grep -q . && bad "a lease is lost" || true
  [ -z "$(dpkg-query -W -f '${Package}\n' 'kea-*' 2> /dev/null | grep -v '^kea-hooks' | xargs -r dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -v '^.n' || true)" ] || bad "the distribution's packages are there"; }
same() { records > $T/now; diff $T/before $T/now || bad "a file, link, owner or mode is not as it was"; }
cut() { # cut <line that is there once> [signal]: the page's script killed in front of that line
  python3 - "$1" "${2:-KILL}" <<'PY'
import sys
s = open("/root/kea-way-back.sh").read(); old, sig = sys.argv[1:]
assert s.count(old) == 1, (s.count(old), old)
open("/var/tmp/wb/cut.sh", "w").write(s.replace(old, "\n        kill -%s $$\n" % sig + old))
PY
  go $T/cut.sh $X; [ "$RC" = 137 ] || bad "it was not cut: exit $RC"; }
PURGING=$'\n        remove_the_distributions; install_iscs' INSTALLED=$'\n        put_back $ETC etc-kea' PUT_BACK=$'\n    start_and_check\n' COPY=$'\n    t=copy.' BETWEEN='echo "Once more'

sudo() { "$@"; }
refused() { # refused <directory> <words>: with and without go the script refuses a link there, stops no daemon and makes no link
  local o; o="$(pgrep -d, kea-dhcp || true)"
  for g in "" go; do RC=0; bash $W $g "${@:2}" > $T/said 2>&1 < /dev/null || RC=$?; stopped "starts no service whose $1 is a link"; [ "$o" = "$(pgrep -d, kea-dhcp || true)" ] || bad "a daemon was stopped for nothing"; done
  ! ls -d /var/l*/kea-way-back.* 2> /dev/null || bad "the question left its names there"; ! systemctl --failed --no-legend | grep run- || bad "the question left a failed unit"; }
as_printed() { # the commands a refusal prints, as they stand there: the copy, where it has one, and the script again
  local c; c="$(sed -n 's/^STOPPED: .* instead: //p' $T/said)"; [ "${1:-}" = no_copy ] || [ -n "$c" ] || bad "no command to copy the leases"; eval "$c" || bad "the printed command fails: $c"
  c="$(sed -n 's/^.*\(sudo bash \/root\/kea-way-back.sh go.*\)$/\1/p' $T/said | tail -n 1)"; [ -n "$c" ] || bad "no command to go on with"; RC=0; eval "$c" > $T/said 2>&1 < /dev/null || RC=$?; }
no_leases() { cp -a /var/lib/kea /srv/leases; rm -rf /var/lib/kea; }  # as apt leaves a host whose directory was a link
unasked() { # unasked <directory> <why> <words>: systemd cannot be asked, and that is no answer: nothing is stopped or moved, no copy is printed, and the command is the same one
  local o; o="$(pgrep -d, kea-dhcp || true)"
  for g in "" go; do RC=0; bash $W $g "${@:3}" > $T/said 2>&1 < /dev/null || RC=$?; stopped "could not be asked whether it starts a service whose $1 is a link: .*$2"; ! grep -q "asked just now\|cp -a" $T/said || bad "it says more than it knows"
    grep -q "Nothing was changed" $T/said && [ "$o" = "$(pgrep -d, kea-dhcp || true)" ] || bad "a daemon was stopped for nothing"; done; }
link_or_copy() { # link_or_copy <words>: on 24.04 the link, on the two others the refusal and what it prints
  if [ "$VERSION_ID" = 24.04 ]; then go $W "$@"; over; [ "$(readlink /var/lib/kea)" = "${1#leases=}" ] || bad "/var/lib/kea is not the link"; else refused /var/lib/kea "$@"; as_printed; over; [ "$CELL" = dropin ] || same; fi; }
other_end() { # the right answer, after a wrong one
  go $W $L; over; same; [ "$(readlink /var/log/kea)" = /srv/logs ] && grep -q "the old log" /var/log/kea/old.log || bad "/var/log/kea is not its link"
  [[ $CELL != other_answer_done && $CELL != other_answer_logs ]] || grep -q "isc-kea-dhcp4-server SERVES NOW AND IS STOPPED" $T/said || bad "a daemon that serves is stopped and it is not said"
  for n in "10.99.0.101 to 02:00:00:00:00:99: YOUR LEASE FILE HAS IT FOR ANOTHER CLIENT, 02:00:00:00:00:01" "2001:db8:291::101 to 00:01:00:99 iaid 9: YOUR LEASE FILE HAS IT FOR ANOTHER CLIENT, 00:01:00:01 iaid 1"; do grep -q "$n" $T/said || bad "not said: $n"; done
  grep -q "^ *2001:db8:291::140 to 00:01:00:40 iaid 4$" $T/said || bad "the IPv6 address given out in between is not named"
  grep -q "^ *10.99.0.140 to 02:00:00:00:00:40$" $T/said && grep -q '^10.99.0.140,' /root/kea-way-back.done*/kept/var_lib_kea.*/kea-leases4.csv* || bad "the lease given out in between is not named, or not kept"
  ! grep -q '^10.99.0.140,' /var/lib/kea/kea-leases4.csv* || bad "it was merged"
  go $W $L; if [ "$CELL" = other_answer_version ]; then stopped "put back already, in another way"; ! grep -q "sudo bash" $T/said || bad "it prints a command that never gets further"; serves || bad "the refusal after DONE stops Kea"; else grep -q "Nothing to put back" $T/said || bad "a second time"; fi; }

if [ "$CELL" = prepare ]; then
  printf '[Unit]\nDefaultDependencies=no\nBefore=sysinit.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh -c "sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0; ip link add vk0 type veth peer name vc0; ip addr add 10.99.0.1/24 dev vk0; ip link set vk0 addrgenmode none; ip -6 addr add 2001:db8:291::1/64 dev vk0 nodad; ip -6 addr add fe80::291/64 dev vk0 nodad; ip link set vk0 up; ip link set vc0 up; true"\n[Install]\nWantedBy=sysinit.target\n' > /etc/systemd/system/wb-net.service
  systemctl enable --now wb-net > /dev/null 2>&1
  curl -fsSL https://dl.cloudsmith.io/public/isc/kea-3-0/gpg.key | gpg --dearmor -o /usr/share/keyrings/isc-kea.gpg
  echo "deb [signed-by=/usr/share/keyrings/isc-kea.gpg] https://dl.cloudsmith.io/public/isc/kea-3-0/deb/ubuntu $VERSION_CODENAME main" > /etc/apt/sources.list.d/isc-kea.list
  apt-get update -q > $T/apt 2>&1; apt-get install -y -q isc-kea-dhcp4 isc-kea-dhcp6 isc-kea-hooks >> $T/apt 2>&1
  mkdir -p /etc/kea/keys; echo a > "/etc/kea/my notes.txt"; echo k > /etc/kea/keys/tls.key; chmod 600 /etc/kea/keys/tls.key; chmod 750 /etc/kea/keys; ln -s keys/tls.key /etc/kea/current.key
  echo '{"Dhcp4":{"interfaces-config":{"interfaces":["vk0"]},"lease-database":{"type":"memfile","persist":true},"valid-lifetime":3600,"subnet4":[{"id":1,"subnet":"10.99.0.0/24","pools":[{"pool":"10.99.0.100-10.99.0.150"}]}]}}' > /etc/kea/kea-dhcp4.conf
  echo '{"Dhcp6":{"interfaces-config":{"interfaces":["vk0"]},"lease-database":{"type":"memfile","persist":true},"valid-lifetime":3600,"subnet6":[{"id":1,"subnet":"2001:db8:291::/64","interface":"vk0","pools":[{"pool":"2001:db8:291::100-2001:db8:291::1ff"}]}]}}' > /etc/kea/kea-dhcp6.conf
  chown -R _kea:_kea /etc/kea/*.conf; chmod 640 /etc/kea/*.conf; L=$(($(date +%s) + 86400))
  systemctl enable isc-kea-dhcp4-server isc-kea-dhcp6-server > /dev/null 2>&1; systemctl restart isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 4; systemctl stop isc-kea-dhcp4-server isc-kea-dhcp6-server
  for i in 1 2 3; do echo "10.99.0.10$i,02:00:00:00:00:0$i,,86400,$L,1,0,0,,0,,0" >> /var/lib/kea/kea-leases4.csv; echo "2001:db8:291::10$i,00:01:00:0$i,86400,$L,1,3000,0,$i,128,0,0,,,0,,,,0" >> /var/lib/kea/kea-leases6.csv; done
  systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 4; serves || { journalctl -n 30 --no-pager -u 'isc-kea-*'; bad "ISC's Kea does not serve to begin with"; }
  grep -c '^10.99' /var/lib/kea/kea-leases4.csv | grep -qx 3 || bad "kea-dhcp4 did not take the leases"; exit 0
fi

# ── one cell: the operator's host, what the Install did to it, and the way back ─────────────────────────────────────────────────────────────────────
if [ -z "$AGAIN" ]; then
  X=""; serves || sleep 5; serves || bad "ISC's Kea does not serve to begin with"
  # the systemd of 22.04 and of 26.04 starts no unit whose state or log directory is a link, the one of 24.04 does: each is shown here, and then there is no such host
  if [[ $CELL = other_* ]] && [ "$VERSION_ID" != 24.04 ]; then
    mv /var/log/kea /srv/logs 2> /dev/null || mkdir /srv/logs; ln -s /srv/logs /var/log/kea; systemctl restart isc-kea-dhcp4-server || true; sleep 4; ! serves || bad "it does serve over a link: run this cell here too"; echo "  $CELL: no such host on $VERSION_ID"; exit 0
  fi
  if [[ $CELL = refused_* ]] && [ "$VERSION_ID" = 24.04 ]; then
    for d in lib log; do [ -d /var/$d/kea ] || install -d -o _kea -g _kea -m 750 /var/$d/kea; mv /var/$d/kea /srv/$d; ln -s /srv/$d /var/$d/kea; done
    systemctl restart isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 4; serves || bad "it does not serve over the links: run this cell here too"; echo "  $CELL: no such host on $VERSION_ID"; exit 0
  fi
  case $CELL in other_*) install -d -o _kea -g _kea -m 750 /var/log/kea; echo "the old log" > /var/log/kea/old.log; mv /var/log/kea /srv/logs; ln -s /srv/logs /var/log/kea;; esac
  if [ "$CELL" = links ] || [[ $CELL = other_* ]]; then
    systemctl stop isc-kea-dhcp4-server isc-kea-dhcp6-server; mkdir -p /srv; mv /etc/kea /srv/kea; ln -s /srv/kea /etc/kea; mv /srv/kea/kea-dhcp4.conf /srv/dhcp4.conf; ln -s /srv/dhcp4.conf /srv/kea/kea-dhcp4.conf
    mv /var/lib/kea /srv/leases; ln -s /srv/leases /var/lib/kea; X="leases=/srv/leases"
    [ "$VERSION_ID" = 24.04 ] || { systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server || true; sleep 4; ! serves || bad "it does serve over a link: run this cell here as on 24.04"
      systemctl stop isc-kea-dhcp4-server isc-kea-dhcp6-server; systemctl reset-failed; rm /var/lib/kea; mv /srv/leases /var/lib/kea; X=""; }
    systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 4; serves || bad "ISC's Kea does not serve over the links"
  fi
  if [ "$CELL" = dropin ]; then  # an operator who changed the units, so that Kea serves over a link on every release
    for n in 4 6; do mkdir -p /etc/systemd/system/isc-kea-dhcp$n-server.service.d; printf '[Service]\nStateDirectory=\nLogsDirectory=\n' > /etc/systemd/system/isc-kea-dhcp$n-server.service.d/ours.conf; done; systemctl daemon-reload
    systemctl stop isc-kea-dhcp4-server isc-kea-dhcp6-server; mv /var/lib/kea /srv/leases; ln -s /srv/leases /var/lib/kea; systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 4; serves || bad "Kea does not serve over the link with its units changed"
  fi
  systemctl stop isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 1
  python3 - <<'PY'
import os, struct
f = "/etc/kea/keys/tls.key"  # an ACL that lets one more user read it, and a note of the operator's
os.setxattr(f, "system.posix_acl_access", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in ((1, 6, 2**32 - 1), (2, 4, 1), (4, 0, 2**32 - 1), (16, 4, 2**32 - 1), (32, 0, 2**32 - 1))))
os.setxattr(f, "user.from", b"the CA of the house")
PY
  records > $T/before; grep -q posix_acl_access $T/before || bad "no ACL on this file system: this cell proves less than it says"; cp /var/lib/kea/kea-leases4.csv $T/leases4; cp /var/lib/kea/kea-leases6.csv $T/leases6; systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 3
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d  # the distribution's daemon fails to start there, as it does on the operator's files
  if [ "${VERSION_ID%%.*}" -ge 26 ]; then apt-get install -y -q kea-dhcp6-server > $T/apt 2>&1 || true; else apt-get install -y -q kea-dhcp6-server isc-kea-common- > $T/apt 2>&1 || true; fi
  rm /usr/sbin/policy-rc.d; [ "$(dpkg-query -W -f '${db:Status-Abbrev}' isc-kea-dhcp4)" != "ii " ] || { tail -n 5 $T/apt; bad "the Install did not remove ISC's Kea: this cell proves nothing"; }
  python3 - <<'PY'
import hashlib, re
page = open("/src/docs/troubleshooting.md", encoding="utf-8").read()
block = re.search(r"^   sudo tee /root/kea-way-back\.sh > /dev/null <<'END_OF_SCRIPT'\n(.*?)^   END_OF_SCRIPT\n", page, re.S | re.M).group(1)
script = "".join(x.removeprefix("   ") for x in block.splitlines(True)) if hasattr(str, "removeprefix") else "".join(x[3:] if x.startswith("   ") else x for x in block.splitlines(True))
assert hashlib.sha256(script.encode()).hexdigest() in page
open("/root/kea-way-back.sh", "w", encoding="utf-8").write(script)
PY
  records > $T/broken; bash $W $X > $T/said 2>&1 || bad "the look stops"; records | diff $T/broken - || bad "the look changed something"
  if [[ $CELL = other_* ]]; then rm -f /var/log/kea; install -d -o _kea -g _kea -m 750 /var/log/kea; elif [ -n "$X" ]; then go; stopped "answer what is asked above"; fi
  case $CELL in
    plain|links) go $W $X; over; same; go; grep -q "Nothing to put back" $T/said || bad "a second time";;
    restart_purging) cut "$PURGING"; exit 9;;
    restart_installed) cut "$INSTALLED"; exit 9;;
    restart_put_back) cut "$PUT_BACK"; exit 9;;
    killed_copy) cut "$COPY"; go; over; same;;
    killed_put_back) cut "$INSTALLED"; python3 - <<'PY'
s = open("/root/kea-way-back.sh").read(); old = 'mv -T -- "$t.kea-way-back" "$t" || return 1; fi'; assert s.count(old) == 1
open("/var/tmp/wb/cut.sh", "w").write(s.replace(old, "kill -KILL $$; " + old))
PY
      rm /etc/kea/keys/tls.key; go $T/cut.sh; [ "$RC" = 137 ] || bad "it was not cut in put_back"; go; over; same;;
    edited_now|edited_copy) cut "$INSTALLED"; cp /root/kea-way-back/copy/etc-kea/kea-dhcp4.conf /etc/kea/kea-dhcp4.conf; sed -i '1s,^,// edited since\n,' /etc/kea/kea-dhcp4.conf
      bash $W > $T/said 2>&1 || bad look; grep -q "kea-dhcp4.conf: sudo diff" $T/said || bad "the look does not name the edited file"; go; stopped "answer what is asked"; grep -q "edited since" /etc/kea/kea-dhcp4.conf || bad "written over before the answer"
      go $W "files=${CELL#edited_}"; over; if [ "$CELL" = edited_now ]; then grep -q "edited since" /etc/kea/kea-dhcp4.conf || bad "the edit is lost"; else same; grep -rq "edited since" /root/kea-way-back.done-*/kept || bad "the edit was not kept"; fi;;
    no_repository) mv /etc/apt/sources.list.d/isc-kea.list $T/; RC=0; bash $W > $T/said 2>&1 || RC=$?; stopped "apt cannot get isc-kea"; mv $T/isc-kea.list /etc/apt/sources.list.d/; go; over; same;;
    lock_held) python3 -c 'import fcntl, time; f = open("/var/lib/dpkg/lock-frontend", "w"); fcntl.lockf(f, fcntl.LOCK_EX); time.sleep(300)' & L=$!; sleep 1; go; stopped "another apt or dpkg runs"; kill $L; go; over; same;;
    offline) O="$(pgrep -d, kea-dhcp || true)"; cp /etc/resolv.conf $T/; : > /etc/resolv.conf; go; [ "$RC" = 1 ] || bad "no stop"; [ "$O" = "$(pgrep -d, kea-dhcp || true)" ] || bad "a daemon was stopped for nothing"; cat $T/resolv.conf > /etc/resolv.conf; go; over; same;;
    served_since) cut "$INSTALLED"; echo "10.99.0.120,02:00:00:00:00:20,,86400,$(($(date +%s) + 86400)),1,0,0,,0,,0" >> /var/lib/kea/kea-leases4.csv; go; over; same; grep -q '^10.99.0.120,' /var/lib/kea/kea-leases4.csv || bad "the lease given since is lost";;
    read_only) mount --bind /etc/kea /etc/kea && mount -o remount,bind,ro /etc/kea || bad "this container may not mount"; go; [ "$RC" = 1 ] || bad "no stop on a read-only /etc/kea"; umount /etc/kea; go; over; same;;
    leases_itself) install -d -o _kea -g _kea -m 750 /var/log/kea /var/lib/kea/in;  # not every release has the first one then
      cp /var/lib/kea/*.csv /var/lib/kea/in/; for w in leases=/var/lib/kea/in logs=/var/log; do RC=0; bash $W $w > $T/said 2>&1 || RC=$?; stopped "cannot be a link to it"; done; rm -r /var/lib/kea/in
      bash $W leases=/var/lib/kea logs=/var/log/kea > $T/said 2>&1 || bad "the look stops"; [ "$(grep -c "no link is made" $T/said)" = 2 ] || bad "the look does not say it"; go $W leases=/var/lib/kea logs=/var/log/kea; over; same; [ ! -L /var/log/kea ] || bad "/var/log/kea is a link";;
    root_given) for w in leases=/ logs=/; do RC=0; timeout -k 5 60 bash $W $w > $T/said 2>&1 || RC=$?; stopped "$w is in .* or has .* in it"; RC=0; timeout -k 5 60 bash $W go $w > $T/said 2>&1 || RC=$?; stopped "$w is in .* or has .* in it"; serves || bad "a daemon was stopped for nothing"; done  # not read through first
      cut "$INSTALLED"; for w in logs leases; do go $W $w=/srv/gone; stopped "there is no such directory.*or leave $w= out"; done; go; over; same;;
    refused_gone) no_leases; go; stopped "answer what is asked above"; refused /var/lib/kea leases=/srv/leases; as_printed; over; same;;
    refused_there) cp -a /var/lib/kea /srv/leases; refused /var/lib/kea leases=/srv/leases; as_printed; over; same; ls -d /var/lib/kea.[0-9]* > /dev/null || bad "what was there is not kept";;
    refused_cut|refused_put_back|refused_done) no_leases; X=leases=here; case $CELL in refused_cut) cut "$INSTALLED";; refused_put_back) cut "$PUT_BACK";; *) go $W $X; [ "$RC" = 0 ] && serves || bad "leases=here does not end with a Kea that runs";; esac
      cat /var/lib/kea/kea-leases4.csv* 2> /dev/null | grep -q '^10.99' && bad "the leases are there: this cell proves nothing"
      refused /var/lib/kea leases=/srv/leases; as_printed; if [ "$CELL" = refused_done ]; then grep -q "Nothing to put back" $T/said && serves || bad "after DONE"; echo DONE >> $T/said; fi; over; same;;
    refused_logs) mkdir /srv/logs; echo "the old log" > /srv/logs/old.log; refused /var/log/kea logs=/srv/logs; as_printed no_copy; over; same; [ ! -L /var/log/kea ] && grep -q "the old log" /srv/logs/old.log || bad "the logs";;
    refused_link) mv /var/lib/kea /srv/leases; ln -s /srv/leases /var/lib/kea; refused /var/lib/kea; as_printed; over; same; [ ! -L /var/lib/kea ] || bad "the link is there";;  # a person made the link again before the script ran
    unasked_full) install -d -o _kea -g _kea -m 750 /var/log/kea; mkdir /srv/logs /srv/log; echo "the old log" > /srv/logs/old.log; cp -a /var/log/. /srv/log/  # /var/log is a file system of its own, and full
      mount -t tmpfs -o size=64m,nr_inodes=400 none /var/log || bad "this container may not mount"; cp -a /srv/log/. /var/log/; i=0; while { : > /var/log/fill.$((i += 1)); } 2> /dev/null; do :; done
      unasked /var/log/kea "No space left" logs=/srv/logs; rm /var/log/fill.*
      if [ "$VERSION_ID" = 24.04 ]; then as_printed no_copy; over; same; [ "$(readlink /var/log/kea)" = /srv/logs ] && grep -q "the old log" /var/log/kea/old.log || bad "/var/log/kea is not its link"; else refused /var/log/kea logs=/srv/logs; as_printed no_copy; over; same; fi;;
    unasked_command) no_leases; mv /usr/bin/systemd-run $T/; unasked /var/lib/kea "systemd-run" leases=/srv/leases; mv $T/systemd-run /usr/bin/; link_or_copy leases=/srv/leases;;
    blank) cp -a /var/lib/kea "/srv/it's my leases"; rm -rf /var/lib/kea; mv /usr/bin/systemd-run $T/; unasked /var/lib/kea "systemd-run" "leases=/srv/it's my leases"; mv $T/systemd-run /usr/bin/
      if [ "$VERSION_ID" = 24.04 ]; then as_printed no_copy; over; [ "$(readlink /var/lib/kea)" = "/srv/it's my leases" ] || bad "/var/lib/kea is not the link"; else link_or_copy "leases=/srv/it's my leases"; fi;;
    dropin) link_or_copy leases=/srv/leases; if [ "$VERSION_ID" != 24.04 ]; then  # as the page says: the link again by hand after DONE
        systemctl stop isc-kea-dhcp4-server isc-kea-dhcp6-server; mv /srv/leases /srv/leases.old; mv /var/lib/kea /srv/leases; ln -s /srv/leases /var/lib/kea; systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 4; fi
      same; go; [ "$RC" = 0 ] && grep -q "Nothing to put back" $T/said && ! grep -q "DOES NOT RUN\|starts no service" $T/said && serves || bad "an alarm over a host that serves"; echo DONE >> $T/said; over;;
    down_after_done) go; over; same; systemctl stop isc-kea-dhcp4-server; go; [ "$RC" = 1 ] && grep -q "isc-kea-dhcp4-server.service DOES NOT RUN: sudo journalctl" $T/said && grep -q "Nothing to put back" $T/said || bad "a daemon is down and it is not said"
      systemctl stop isc-kea-dhcp6-server; mv /var/lib/kea /srv/leases; ln -s /srv/leases /var/lib/kea; systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server || true; sleep 4
      if [ "$VERSION_ID" = 24.04 ]; then serves || bad "it does not serve over the link"; go; [ "$RC" = 0 ] && grep -q "Nothing to put back" $T/said || bad "an alarm over a host that serves"; else
        ! serves || bad "it does serve over a link"; for _ in $(seq 8); do systemctl restart isc-kea-dhcp4-server isc-kea-dhcp6-server 2> /dev/null || true; done
        journalctl --no-pager -n 20 -u isc-kea-dhcp4-server | grep -q "repeated too quickly" || bad "systemd's start limit is not reached: this cell proves less than it says"
        refused /var/lib/kea; grep -q "isc-kea-dhcp4-server.service DOES NOT RUN" $T/said || bad "the daemons are not named"
        for _ in $(seq 8); do systemctl restart isc-kea-dhcp4-server isc-kea-dhcp6-server 2> /dev/null || true; done; as_printed; [ "$RC" = 0 ] && grep -q "Nothing to put back" $T/said || bad "the printed commands do not end it"; fi
      echo DONE >> $T/said; over;;
    link_to_itself) systemctl stop kea-dhcp6-server 2> /dev/null || true; install -d -o _kea -g _kea -m 750 /var/log/kea; mkdir -p /root/kea-way-back/kept  # the state the text before C3-6 left
      for d in lib log; do mv -T /var/$d/kea /root/kea-way-back/kept/var_${d}_kea.1798780116940548310; ln -s /var/$d/kea /var/$d/kea; done
      go $W leases=/var/lib/kea; over; same; [ -d /var/log/kea ] && [ ! -L /var/log/kea ] || bad "/var/log/kea is still a link to itself";;
    other_answer_cut|other_answer_done|other_answer_restart|other_answer_put_back|other_answer_version|other_answer_logs) L="$X logs=/srv/logs"; X=leases=here; case $CELL in other_answer_cut|other_answer_restart|other_answer_version|other_answer_logs) cut "$INSTALLED";; other_answer_put_back) cut "$PUT_BACK";; *) go $W $X; serves || bad "the first answer does not end with a Kea that runs";; esac
      [ ! -L /var/lib/kea ] || bad "the link is there: this cell proves nothing"; systemctl stop 'isc-kea-dhcp*'; cat /var/lib/kea/kea-leases4.csv* 2> /dev/null | grep -q '^10.99' && bad "the leases are there: this cell proves nothing"
        E=$(($(date +%s) + 86400))  # a Kea with no leases gives from the start of the pool: .101 and ::101 are another client's in the right files
        printf '%s\n' "10.99.0.140,02:00:00:00:00:40,,86400,$E,1,0,0,,0,,0" "10.99.0.101,02:00:00:00:00:99,,86400,$E,1,0,0,,0,,0" | { [ -s /var/lib/kea/kea-leases4.csv ] || echo address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id; cat; } >> /var/lib/kea/kea-leases4.csv
        printf '%s\n' "2001:db8:291::140,00:01:00:40,86400,$E,1,3000,0,4,128,0,0,,,0,,,,0" "2001:db8:291::101,00:01:00:99,86400,$E,1,3000,0,9,128,0,0,,,0,,,,0" | { [ -s /var/lib/kea/kea-leases6.csv ] || echo address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,hwtype,hwaddr_source,pool_id; cat; } >> /var/lib/kea/kea-leases6.csv
        chown _kea:_kea /var/lib/kea/kea-leases[46].csv; [ "$CELL" != other_answer_done ] || { systemctl start isc-kea-dhcp4-server isc-kea-dhcp6-server; sleep 4; serves || bad "Kea does not serve in between"; }
      if [ "$CELL" = other_answer_version ]; then V=$(apt-cache madison isc-kea-common | awk 'NR == 2 {print $3}'); [ -n "$V" ] || bad "the repository has one version only"
        apt-get install -y -q --allow-downgrades -o Dpkg::Options::=--force-confold isc-kea-common=$V isc-kea-hooks=$V isc-kea-dhcp4=$V isc-kea-dhcp6=$V > $T/apt 2>&1 || { tail -n 5 $T/apt; bad "the older version is not installed"; }; fi
      if [ "$CELL" = other_answer_logs ]; then bash $W logs=/srv/logs > $T/said 2>&1 || bad "the look stops"; go $W logs=/srv/logs; [ "$RC" = 0 ] && serves && grep -q "^DONE" $T/said || bad "logs= alone does not end with a Kea that runs"; fi
      bash $W $L > $T/said 2>&1 || bad "the look stops"; [ "$CELL" = other_answer_logs ] || [ "$(grep -c "becomes a link to" $T/said)" = "$(wc -w <<< "$L")" ] || bad "the look passes over a word"
      case $CELL in other_answer_restart|other_answer_put_back) X="$L"; cut "$BETWEEN"; [ ! -L /var/lib/kea ] || bad "the link is there: this cell proves nothing"; exit 9;; esac
      other_end; [ "$CELL" != other_answer_version ] || [ "$(dpkg-query -W -f '${Version}' isc-kea-dhcp4)" = "$V" ] || bad "the version a person installed did not stay";;
  esac
  exit 0
fi
X=""; sleep 5
if [ "$CELL" = restart_put_back ]; then serves || bad "the files are back, and Kea does not start with the machine"; O="$(pgrep -d, kea-dhcp)"; go; over; same; [ "$O" = "$(pgrep -d, kea-dhcp)" ] || bad "it stopped a daemon that serves"
elif [[ $CELL = other_* ]]; then ! pgrep kea-dhcp > /dev/null || bad "a Kea daemon started between the two passes"; L="leases=/srv/leases logs=/srv/logs"
  [ "$CELL" != other_answer_restart ] || { X="$L"; cut "$INSTALLED"; [ -L /var/lib/kea ] || bad "the link is not there: this cell proves nothing"; }  # and the run that finishes names the addresses
  other_end
else ! pgrep kea-dhcp > /dev/null || bad "a Kea daemon started before the files were back"; grep -q "sudo bash /root/kea-way-back.sh go" $T/said || true; go; over; same; fi
