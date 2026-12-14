Name:           repudiator-tokend
Version:        0.0.0
Release:        1%{?dist}
Summary:        Token self-service of mod_repudiator

License:        GPLv3+
URL:            https://github.com/adlerre/mod_repudiator
# The source tarball of mod_repudiator, created by the workflow; it carries the built pages (dist/tokend)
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
# The mails go through the local MTA
Requires:       %{_sbindir}/sendmail
%{?systemd_requires}

%description
Users apply for a token of mod_repudiator through a form and confirm their
e-mail address, the admin approves the request in the admin view and the user
retrieves the token once. Serves the revocation list for the proxies
(RepudiatorTokenRevokeURL), reminds the holders before the expiry and, with
repudiator-statd, suspends tokens over their quota. The pages in
/usr/share/repudiator-tokend/web are served by a web server in front of it,
which also does TLS and the login of the admins; see
repudiator-tokend-httpd.conf in the documentation.

%prep
%autosetup -n mod_repudiator-%{version}

%build
%{?set_build_flags}
%make_build -C tokend VERSION=%{version}

%install
install -D -pm 755 tokend/repudiator-tokend %{buildroot}%{_sbindir}/repudiator-tokend
install -D -pm 640 conf/repudiator-tokend.conf %{buildroot}%{_sysconfdir}/repudiator-tokend.conf
install -D -pm 644 packaging/systemd/repudiator-tokend.service %{buildroot}%{_unitdir}/repudiator-tokend.service
for d in de en admin; do
    install -d -m 755 %{buildroot}%{_sysconfdir}/repudiator-tokend/mail/$d
    install -pm 644 conf/tokend-mail/$d/*.txt %{buildroot}%{_sysconfdir}/repudiator-tokend/mail/$d/
done
install -d -m 750 %{buildroot}%{_sharedstatedir}/repudiator-tokend
install -d -m 755 %{buildroot}%{_datadir}/repudiator-tokend/web
cp -pr dist/tokend/. %{buildroot}%{_datadir}/repudiator-tokend/web/
find %{buildroot}%{_datadir}/repudiator-tokend/web -type d -exec chmod 755 {} +
find %{buildroot}%{_datadir}/repudiator-tokend/web -type f -exec chmod 644 {} +

%check
tokend/repudiator-tokend -v

%pre
getent group repudiator-tokend >/dev/null || groupadd -r repudiator-tokend
getent passwd repudiator-tokend >/dev/null || \
    useradd -r -g repudiator-tokend -d %{_sharedstatedir}/repudiator-tokend -s /sbin/nologin \
        -c "Token self-service of mod_repudiator" repudiator-tokend
exit 0

%post
%systemd_post repudiator-tokend.service

%preun
%systemd_preun repudiator-tokend.service

%postun
%systemd_postun_with_restart repudiator-tokend.service

%files
%license LICENSE
%doc conf/repudiator-tokend-httpd.conf
# Holds the secrets of the tokens
%attr(0640,root,repudiator-tokend) %config(noreplace) %{_sysconfdir}/repudiator-tokend.conf
%dir %{_sysconfdir}/repudiator-tokend
%dir %{_sysconfdir}/repudiator-tokend/mail
%dir %{_sysconfdir}/repudiator-tokend/mail/de
%dir %{_sysconfdir}/repudiator-tokend/mail/en
%dir %{_sysconfdir}/repudiator-tokend/mail/admin
%config(noreplace) %{_sysconfdir}/repudiator-tokend/mail/*/*.txt
%{_sbindir}/repudiator-tokend
%{_unitdir}/repudiator-tokend.service
%dir %attr(0750,repudiator-tokend,repudiator-tokend) %{_sharedstatedir}/repudiator-tokend
%{_datadir}/repudiator-tokend/


%changelog
