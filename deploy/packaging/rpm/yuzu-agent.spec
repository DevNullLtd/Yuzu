%{!?_sysusersdir:%global _sysusersdir /usr/lib/sysusers.d}
Name:           yuzu-agent
Version:        0.1.0
Release:        1%{?dist}
Summary:        Yuzu endpoint management agent
License:        AGPL-3.0-or-later
URL:            https://github.com/DevNullLtd/Yuzu
Requires:       procps-ng
Suggests:       zenity libnotify

%description
Enterprise endpoint management platform — agent component.
Runs on managed endpoints with plugin architecture for
system queries, actions, and compliance monitoring.

%install
install -D -m 0755 %{_sourcedir}/yuzu-agent %{buildroot}%{_bindir}/yuzu-agent
install -D -m 0644 %{_sourcedir}/yuzu-agent.service %{buildroot}%{_unitdir}/yuzu-agent.service
install -D -m 0755 %{_sourcedir}/yuzu-agent-dmi-snapshot.sh %{buildroot}%{_datadir}/yuzu/scripts/yuzu-agent-dmi-snapshot.sh
# Read-only firewall snapshot broker (ADR-3007). No %post step: the agent unit's Wants= pulls the
# socket in whenever the agent starts, and the socket's PartOf= stops it with the agent.
install -D -m 0644 %{_sourcedir}/yuzu-fw-snapshot.socket %{buildroot}%{_unitdir}/yuzu-fw-snapshot.socket
install -D -m 0644 %{_sourcedir}/yuzu-fw-snapshot@.service %{buildroot}%{_unitdir}/yuzu-fw-snapshot@.service
install -D -m 0755 %{_sourcedir}/yuzu-fw-snapshot.sh %{buildroot}%{_datadir}/yuzu/scripts/yuzu-fw-snapshot.sh
# User-session helper (docs/user-session-bridge.md, "Linux"): the program each user's own systemd manager
# runs, the path and service units that start it, and the link that has every manager watch for it.
install -D -m 0755 %{_sourcedir}/yuzu-session-helper %{buildroot}/usr/libexec/yuzu/yuzu-session-helper
install -D -m 0644 %{_sourcedir}/yuzu-session-helper.path %{buildroot}/usr/lib/systemd/user/yuzu-session-helper.path
install -D -m 0644 %{_sourcedir}/yuzu-session-helper.service %{buildroot}/usr/lib/systemd/user/yuzu-session-helper.service
install -d -m 0755 %{buildroot}/usr/lib/systemd/user/paths.target.wants
ln -s ../yuzu-session-helper.path %{buildroot}/usr/lib/systemd/user/paths.target.wants/yuzu-session-helper.path
install -d -m 0755 %{buildroot}%{_libdir}/yuzu/plugins
install -d -m 0750 %{buildroot}/var/lib/yuzu-agent
# OTA update trust anchor (#416/#3807), at parity with debian/postinst. root-owned
# and 0755: on Linux the agent runs unprivileged, so it genuinely cannot rewrite
# the anchor that authorises its own updates. Empty by design -- the operator
# places the PEM bundle here; nothing is installed into it.
install -d -m 0755 %{buildroot}/etc/yuzu-agent
install -d -m 0755 %{buildroot}/etc/yuzu-agent/certs

# Agent core shared library (plugins link against it)
if ls %{_sourcedir}/libyuzu_agent_core.so* 1>/dev/null 2>&1; then
    install -m 0755 %{_sourcedir}/libyuzu_agent_core.so* %{buildroot}%{_libdir}/yuzu/
fi

# ldconfig configuration
install -D -m 0644 /dev/null %{buildroot}/etc/ld.so.conf.d/yuzu.conf
echo "%{_libdir}/yuzu" > %{buildroot}/etc/ld.so.conf.d/yuzu.conf

# Install plugins if present
if ls %{_sourcedir}/plugins/*.so 1>/dev/null 2>&1; then
    install -m 0755 %{_sourcedir}/plugins/*.so %{buildroot}%{_libdir}/yuzu/plugins/
fi

# Service account as a sysusers.d entry (#5142). rpm >= 4.19 turns the
# yuzu-agent-owned paths in %files into Requires: user(yuzu-agent) and
# group(yuzu-agent), and this file into the matching Provides, so the package
# satisfies its own requirement. %pre still creates the account.
install -d -m 0755 %{buildroot}%{_sysusersdir}
printf 'u yuzu-agent - "Yuzu agent" /var/lib/yuzu-agent /sbin/nologin\n' > %{buildroot}%{_sysusersdir}/yuzu-agent.conf

%pre
getent group yuzu-agent >/dev/null 2>&1 || groupadd -r yuzu-agent
getent passwd yuzu-agent >/dev/null 2>&1 || useradd -r -g yuzu-agent -d /var/lib/yuzu-agent -s /sbin/nologin yuzu-agent

%post
%systemd_post yuzu-agent.service
ldconfig
# A user manager that is already running reads the new user units only after a reload, so each signed-in
# user's manager is reloaded and its path unit started. runuser is util-linux, on every supported
# distribution, and finds the manager through XDG_RUNTIME_DIR; `systemctl --user -M` needs systemd 248.
# Every step is best effort: a manager that cannot be reached starts the path unit at that user's next
# sign-in, because the package links it into paths.target.wants.
if [ -d /run/systemd/system ]; then
    loginctl list-users --no-legend 2>/dev/null | while read -r uid name _; do
        case "$uid" in ''|0|*[!0-9]*) continue ;; esac
        case "$name" in ''|-*) continue ;; esac
        runuser -u "$name" -- env XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user daemon-reload </dev/null || true
        runuser -u "$name" -- env XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user start yuzu-session-helper.path </dev/null || true
    done || true
fi

%preun
%systemd_preun yuzu-agent.service
# On erase, stop the helper's path unit, and a helper it started, in each signed-in user's manager.
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    loginctl list-users --no-legend 2>/dev/null | while read -r uid name _; do
        case "$uid" in ''|0|*[!0-9]*) continue ;; esac
        case "$name" in ''|-*) continue ;; esac
        runuser -u "$name" -- env XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user stop yuzu-session-helper.path yuzu-session-helper.service </dev/null || true
    done || true
fi

%postun
%systemd_postun_with_restart yuzu-agent.service
ldconfig

%files
%{_bindir}/yuzu-agent
%{_unitdir}/yuzu-agent.service
%{_datadir}/yuzu/scripts/yuzu-agent-dmi-snapshot.sh
%{_unitdir}/yuzu-fw-snapshot.socket
%{_unitdir}/yuzu-fw-snapshot@.service
%{_datadir}/yuzu/scripts/yuzu-fw-snapshot.sh
%dir /usr/libexec/yuzu
/usr/libexec/yuzu/yuzu-session-helper
/usr/lib/systemd/user/yuzu-session-helper.path
/usr/lib/systemd/user/yuzu-session-helper.service
%dir /usr/lib/systemd/user/paths.target.wants
/usr/lib/systemd/user/paths.target.wants/yuzu-session-helper.path
%dir %{_libdir}/yuzu
%{_libdir}/yuzu/libyuzu_agent_core.so*
%dir %{_libdir}/yuzu/plugins
%{_libdir}/yuzu/plugins/*.so
/etc/ld.so.conf.d/yuzu.conf
%dir %attr(0750,yuzu-agent,yuzu-agent) /var/lib/yuzu-agent
%dir %attr(0755,root,root) /etc/yuzu-agent
%dir %attr(0755,root,root) /etc/yuzu-agent/certs
%{_sysusersdir}/yuzu-agent.conf
