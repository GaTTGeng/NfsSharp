#!/usr/bin/env bash

set -euo pipefail

readonly export_root="/srv/nfssharp-v42-kerberos"
readonly rw_export="${export_root}/export"
readonly fixture_marker="${export_root}/.nfssharp-kerberos-integration-fixture"
readonly fixture_marker_content="NfsSharp Linux kernel NFSv4.2 Kerberos integration fixture"
readonly created_users_file="${export_root}/.nfssharp-created-users"
readonly runtime_dir="/run/nfssharp-v42-kerberos"
readonly kdc_dir="${runtime_dir}/kdc"
readonly client_dir="${runtime_dir}/client"
readonly gssproxy_dir="${runtime_dir}/gssproxy.d"
readonly exports_file="/etc/exports.d/nfssharp-v42-kerberos.exports"
readonly nfs_conf_file="/etc/nfs.conf.d/nfssharp-v42-kerberos.conf"
readonly gssproxy_dropin="/etc/systemd/system/gssproxy.service.d/nfssharp-v42-kerberos.conf"
readonly config_marker="# Managed by the NfsSharp Linux kernel NFSv4.2 Kerberos integration fixture."
readonly realm="TEST.LOCAL"
readonly service_principal="nfs/nfs.test.local@${realm}"
readonly kdc_port="18888"
readonly alice_user="nfssharp-alice"
readonly alice_uid="2001"

if [[ "${EUID}" -ne 0 || "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted || -z "${SUDO_USER:-}" ]]; then
  echo "Use a fresh GitHub-hosted ephemeral runner (sudo as its workflow user)." >&2
  exit 1
fi

require_fixture_owned_or_absent() {
  local path="$1"

  if [[ -L "${path}" ]]; then
    echo "Refusing to replace symbolic link ${path}." >&2
    exit 1
  fi

  if [[ -e "${path}" ]] &&
     { [[ ! -f "${path}" ]] || [[ "$(head -n 1 -- "${path}")" != "${config_marker}" ]]; }; then
    echo "Refusing to replace host-owned configuration ${path}." >&2
    exit 1
  fi
}

require_fixture_owned_or_absent "${exports_file}"
require_fixture_owned_or_absent "${nfs_conf_file}"
require_fixture_owned_or_absent "${gssproxy_dropin}"

if [[ -L "${export_root}" ]]; then
  echo "Refusing to reuse symbolic link ${export_root}." >&2
  exit 1
fi

if [[ -e "${export_root}" ]] &&
   { [[ ! -d "${export_root}" ]] ||
     [[ ! -f "${fixture_marker}" ]] ||
     [[ -L "${fixture_marker}" ]] ||
     [[ "$(cat -- "${fixture_marker}")" != "${fixture_marker_content}" ]]; }; then
  echo "Refusing to reuse ${export_root} without a valid fixture marker." >&2
  exit 1
fi

if [[ -e "${runtime_dir}" || -L "${runtime_dir}" ]] || [[ -n "$(ss -Hlntup 'sport = :18888')" ]]; then
  echo "Refusing to reuse an existing runtime directory or occupied fixture port." >&2
  exit 1
fi

if systemctl is-active --quiet nfs-server.service || systemctl is-active --quiet krb5-kdc.service ||
   [[ -n "$(ss -Hltn 'sport = :2049')" ]]; then
  echo "Refusing to replace an active NFS or Kerberos service." >&2
  exit 1
fi

# Do not allow package post-install hooks to start unconfigured servers.
systemctl mask --runtime nfs-server.service krb5-kdc.service krb5-admin-server.service
export DEBIAN_FRONTEND=noninteractive
apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources -o Dir::Etc::sourceparts=- update
apt-get install --yes --no-install-recommends \
  nfs-kernel-server \
  rpcbind \
  gssproxy \
  krb5-kdc \
  krb5-admin-server \
  krb5-user

modprobe -q auth_rpcgss || true
modprobe -q rpcsec_gss_krb5 || true
if [[ ! -e /proc/net/rpc/use-gss-proxy ]]; then
  echo "Kernel RPCSEC_GSS support (/proc/net/rpc/use-gss-proxy) is not available." >&2
  exit 1
fi

install -d -m 0755 "${export_root}"
printf '%s\n' "${fixture_marker_content}" > "${fixture_marker}"
install -d -m 0755 "${rw_export}"
for name in krb5.bin krb5i.bin; do
  install -o "${alice_uid}" -m 0600 /dev/null "${rw_export}/${name}"
done

install -d -m 0755 "${runtime_dir}" "${gssproxy_dir}"
install -d -m 0700 "${kdc_dir}"
install -d -m 0700 "${client_dir}"

touch "${created_users_file}"
ensure_test_user() {
  local username="$1"
  local uid="$2"
  if id -u "${username}" >/dev/null 2>&1; then
    echo "Refusing to reuse existing fixture account ${username}." >&2
    exit 1
  fi
  if getent passwd "${uid}" >/dev/null 2>&1; then
    echo "UID ${uid} is already in use by another user." >&2
    exit 1
  fi
  useradd --uid "${uid}" --no-create-home --shell /usr/sbin/nologin "${username}"
  printf '%s\n' "${username}" >> "${created_users_file}"
}

ensure_test_user "${alice_user}" "${alice_uid}"

cat > "${runtime_dir}/krb5.conf" <<EOF
[libdefaults]
    default_realm = ${realm}
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
    clockskew = 1
    default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96

[realms]
    ${realm} = {
        kdc = 127.0.0.1:${kdc_port}
    }

[domain_realm]
    .test.local = ${realm}
    test.local = ${realm}
EOF
chmod 0644 "${runtime_dir}/krb5.conf"

cat > "${runtime_dir}/kdc.conf" <<EOF
[kdcdefaults]
    kdc_listen = 127.0.0.1:${kdc_port}
    kdc_tcp_listen = 127.0.0.1:${kdc_port}

[realms]
    ${realm} = {
        database_name = ${kdc_dir}/principal
        admin_keytab = ${kdc_dir}/kadm5.keytab
        acl_file = ${kdc_dir}/kadm5.acl
        key_stash_file = ${kdc_dir}/.k5.${realm}
        max_life = 10h 0m 0s
        max_renewable_life = 7d 0h 0m 0s
        supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal
    }
EOF
chmod 0600 "${runtime_dir}/kdc.conf"
touch "${kdc_dir}/kadm5.acl"

export KRB5_CONFIG="${runtime_dir}/krb5.conf"
export KRB5_KDC_PROFILE="${runtime_dir}/kdc.conf"

kdb5_util create -s -P "$(head -c 32 /dev/urandom | base64)" -r "${realm}"
kadmin.local -q "addprinc -randkey ${service_principal}"
kadmin.local -q "ktadd -k ${runtime_dir}/krb5.keytab ${service_principal}"
kadmin.local -q "addprinc -randkey ${alice_user}@${realm}"
kadmin.local -q "ktadd -k ${client_dir}/alice.keytab ${alice_user}@${realm}"

chmod 0600 "${runtime_dir}/krb5.keytab"
chmod 0600 "${client_dir}/alice.keytab"

krb5kdc -P "${runtime_dir}/kdc.pid" </dev/null >/dev/null 2>&1

for attempt in {1..30}; do
  if kinit -k -t "${client_dir}/alice.keytab" -c "${client_dir}/krb5cc_active" "${alice_user}@${realm}" >/dev/null 2>&1; then
    break
  fi
  if [[ "${attempt}" -eq 30 ]]; then
    echo "Disposable MIT KDC did not become ready." >&2
    exit 1
  fi
  sleep 1
done

rm -- "${client_dir}/alice.keytab"
chmod 0600 "${client_dir}/krb5cc_active"
if [[ -n "${SUDO_USER:-}" ]]; then
  chown -R "${SUDO_USER}" "${client_dir}" 2>/dev/null || true
fi

cat > "${runtime_dir}/gssproxy.conf" <<EOF
[gssproxy]
EOF

cat > "${gssproxy_dir}/24-nfs-server.conf" <<EOF
[service/nfs-server]
  mechs = krb5
  socket = /run/gssproxy.sock
  cred_store = keytab:${runtime_dir}/krb5.keytab
  trusted = yes
  kernel_nfsd = yes
  euid = 0
EOF

install -d -m 0755 /etc/systemd/system/gssproxy.service.d /etc/exports.d /etc/nfs.conf.d

printf '%s\n' \
  "${config_marker}" \
  '[Service]' \
  "Environment=KRB5_CONFIG=${runtime_dir}/krb5.conf" \
  'ExecStart=' \
  "ExecStart=/usr/sbin/gssproxy -D -c ${runtime_dir}/gssproxy.conf -C ${gssproxy_dir}" \
  > "${gssproxy_dropin}"

printf '%s\n' \
  "${config_marker}" \
  "${rw_export} 127.0.0.1(rw,sync,no_subtree_check,root_squash,insecure,sec=krb5:krb5i,fsid=0)" \
  > "${exports_file}"

printf '%s\n' \
  "${config_marker}" \
  '[nfsd]' \
  'host = 127.0.0.1' \
  'port = 2049' \
  'udp = n' \
  'tcp = y' \
  'vers2 = n' \
  'vers3 = n' \
  'vers4 = y' \
  'vers4.0 = n' \
  'vers4.1 = n' \
  'vers4.2 = y' \
  'grace-time = 10' \
  > "${nfs_conf_file}"

systemctl unmask --runtime nfs-server.service
systemctl daemon-reload
systemctl restart gssproxy.service
exportfs -ra
systemctl restart nfs-server.service

for attempt in {1..45}; do
  versions=" $(cat /proc/fs/nfsd/versions 2>/dev/null || true) "
  if rpcinfo -n 2049 -t 127.0.0.1 100003 4 >/dev/null 2>&1 &&
     [[ "${versions}" == *" -4.0 "* && "${versions}" != *" +4.1 "* &&
        "${versions}" == *" +4.2 "* && "${versions}" != *" +3 "* &&
        "${versions}" != *" +2 "* ]] &&
     [[ "$(cat /proc/net/rpc/use-gss-proxy 2>/dev/null || true)" == 1 ]] &&
     [[ "$(cat /proc/fs/nfsd/v4_end_grace 2>/dev/null || true)" == Y ]] &&
     [[ "$(ss -Hltn 'sport = :2049' | awk '{ print $4 }')" == 127.0.0.1:2049 ]]; then
    printf 'Linux kernel NFS versions:%s\n' "${versions}"
    exit 0
  fi
  sleep 1
done

echo "The isolated NFSv4.2 Kerberos fixture did not become ready." >&2
systemctl --no-pager status gssproxy.service nfs-server.service >&2 || true
exit 1
