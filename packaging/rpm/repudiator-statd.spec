Name:           repudiator-statd
Version:        0.0.0
Release:        1%{?dist}
Summary:        Statistics server and dashboard of mod_repudiator

License:        GPLv2+
URL:            https://github.com/adlerre/mod_repudiator
# The source tarball of mod_repudiator, created by the workflow; it carries the built dashboard (dist/dashboard)
Source0:        mod_repudiator-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig
BuildRequires:  apr-devel
BuildRequires:  sqlite-devel >= 3.25
BuildRequires:  libmicrohttpd-devel >= 0.9.59
%if 0%{?rhel} >= 9 || 0%{?fedora}
BuildRequires:  systemd-rpm-macros
%else
BuildRequires:  systemd
%endif
Requires(pre):  shadow-utils
%{?systemd_requires}

%description
Receives the signed statistics batches of the mod_repudiator nodes
(RepudiatorStatsServer, RepudiatorStatsSecret), stores raw events and
aggregates in SQLite and serves them through an HTTP API on localhost. The
dashboard in /usr/share/repudiator-statd/dashboard is served by a web server
in front of it, which also does TLS and the login; see
repudiator-statd-httpd.conf in the documentation.

%prep
%autosetup -n mod_repudiator-%{version}

%build
%{?set_build_flags}
%make_build -C statd VERSION=%{version}

%install
install -D -pm 755 statd/repudiator-statd %{buildroot}%{_sbindir}/repudiator-statd
install -D -pm 640 conf/repudiator-statd.conf %{buildroot}%{_sysconfdir}/repudiator-statd.conf
install -D -pm 644 packaging/systemd/repudiator-statd.service %{buildroot}%{_unitdir}/repudiator-statd.service
install -d -m 750 %{buildroot}%{_sharedstatedir}/repudiator-statd
install -d -m 755 %{buildroot}%{_datadir}/repudiator-statd/dashboard
cp -pr dist/dashboard/. %{buildroot}%{_datadir}/repudiator-statd/dashboard/
find %{buildroot}%{_datadir}/repudiator-statd/dashboard -type d -exec chmod 755 {} +
find %{buildroot}%{_datadir}/repudiator-statd/dashboard -type f -exec chmod 644 {} +

%check
statd/repudiator-statd -v

%pre
getent group repudiator-statd >/dev/null || groupadd -r repudiator-statd
getent passwd repudiator-statd >/dev/null || \
    useradd -r -g repudiator-statd -d %{_sharedstatedir}/repudiator-statd -s /sbin/nologin \
        -c "Statistics server of mod_repudiator" repudiator-statd
exit 0

%post
%systemd_post repudiator-statd.service

%preun
%systemd_preun repudiator-statd.service

%postun
%systemd_postun_with_restart repudiator-statd.service

%files
%license LICENSE
%doc conf/repudiator-statd-httpd.conf
# Holds the secrets of the nodes
%attr(0640,root,repudiator-statd) %config(noreplace) %{_sysconfdir}/repudiator-statd.conf
%{_sbindir}/repudiator-statd
%{_unitdir}/repudiator-statd.service
%dir %attr(0750,repudiator-statd,repudiator-statd) %{_sharedstatedir}/repudiator-statd
%{_datadir}/repudiator-statd/


%changelog
