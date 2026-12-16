#!/bin/sh
# Q84 — boot a Kea "host": host keys, Jen's SSH key, sshd, then kea-dhcp4.
# PID 1 stays alive on its own so the scenarios can stop/start sshd and the
# daemon independently, the way they are independent services on a real host.
set -e

ssh-keygen -A >/dev/null
if [ -f /keys/jen_rsa.pub ]; then
  cp /keys/jen_rsa.pub /home/keaadmin/.ssh/authorized_keys
  chown keaadmin:keaadmin /home/keaadmin/.ssh/authorized_keys
  chmod 600 /home/keaadmin/.ssh/authorized_keys
fi

mkdir -p /var/log/kea /var/lib/kea /var/run/kea
# helper build 18 (Q170): the helper takes a control-socket credential only from a file root (or the daemon's account) owns, as the packages leave it on a real host. The bind-mounted
# /etc/kea is written by the CI user, so this node makes the two files root's - the stand-in for the ownership an install gives them.
chown root:root /etc/kea/jen-api.user /etc/kea/jen-api.pw 2>/dev/null || true
/usr/sbin/sshd
/usr/local/bin/keactl start || echo "entrypoint: kea-dhcp4 did not start (see /var/log/kea/kea-dhcp4.stdout)" >&2

# (Q275) kea-dhcp6, after kea-dhcp4, on the default stack (Q276: and, on a lease file with no database, on the lease-file stack, which sets KEA_VARIANT). It is started in the BACKGROUND and
# can fail in any way without touching this script's exit or kea-dhcp4: every scenario but 33 runs the same with or without it, and 33 is the one that goes red when
# it did not come up (its log lines are in /var/log/kea/kea-dhcp6.stdout and kea-admin6.stdout). Its database is Kea's own schema from `kea-admin db-init mysql`
# (kea-admin and the `mysql` client are best-effort installs in the Dockerfile), made here because MariaDB may still be starting when this node is.
kea6_up() {
  set +e
  have_schema() {
    kea-admin db-version mysql -h mariadb -u kea -p kea_pw -n "$KEA6_DB" 2>/dev/null | grep -Eq '^[0-9]+\.[0-9]+'
  }
  i=0
  until have_schema; do
    if [ "$i" -ge 45 ]; then
      echo "entrypoint: no Kea schema in $KEA6_DB after 90 s, kea-dhcp6 not started (see /var/log/kea/kea-admin6.stdout)" >&2
      return 0
    fi
    kea-admin db-init mysql -h mariadb -u kea -p kea_pw -n "$KEA6_DB" >>/var/log/kea/kea-admin6.stdout 2>&1
    i=$((i + 1))
    have_schema || sleep 2
  done
  /usr/local/bin/keactl6 start || echo "entrypoint: kea-dhcp6 did not start (see /var/log/kea/kea-dhcp6.stdout)" >&2
}
if [ -z "$KEA_VARIANT" ] && [ -n "$KEA6_DB" ] && [ -f /etc/kea/kea-dhcp6.conf ] && command -v kea-dhcp6 >/dev/null 2>&1 && command -v kea-admin >/dev/null 2>&1; then
  (kea6_up) &
elif [ "$KEA_VARIANT" = leasefile ] && [ -f /etc/kea/kea-dhcp6.conf ] && command -v kea-dhcp6 >/dev/null 2>&1; then
  # (Q276) the lease-file stack: kea-dhcp6 on a persisted lease file, no database and so no schema to make. Same rule as above: in the background, failing alone.
  (/usr/local/bin/keactl6 start || echo "entrypoint: kea-dhcp6 did not start (see /var/log/kea/kea-dhcp6.stdout)" >&2) &
else
  echo "entrypoint: kea-dhcp6 not started (no kea-dhcp6.conf or kea-dhcp6 in this image, or no kea-admin for the database stack)" >&2
fi

exec tail -f /dev/null
