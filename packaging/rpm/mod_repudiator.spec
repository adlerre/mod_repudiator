Name:           mod_repudiator
Version:        0.0.0
Release:        1%{?dist}
Summary:        Reputation-based limiting/blocking of malicious clients for Apache

Group:          System Environment/Daemons
License:        GPLv3+
URL:            https://github.com/adlerre/mod_repudiator
# Created by the workflow: the files of the repository and the generated templates (src/*_template.c)
Source0:        %{name}-%{version}.tar.gz
BuildRoot:      %{_tmppath}/%{name}-%{version}-%{release}-root-%(%{__id_u} -n)

BuildRequires:  gcc
BuildRequires:  httpd-devel
BuildRequires:  libmaxminddb-devel
BuildRequires:  pcre2-devel
Requires:       httpd
# repudiator-token
Requires:       openssl
Requires:       httpd-mmn = %([ -a %{_includedir}/httpd/.mmn ] && cat %{_includedir}/httpd/.mmn || echo missing)

%description
Reputation-based limiting/blocking of malicious clients for Apache

%prep
%autosetup

%build
apxs -c -DPCRE2 -DREP_VERSION="%{version}" -lmaxminddb -lpcre2-8 -Wc,"%{optflags}" src/mod_repudiator.c


%install
rm -rf $RPM_BUILD_ROOT
mkdir -pm 755 \
    $RPM_BUILD_ROOT%{_libdir}/httpd/modules \
    $RPM_BUILD_ROOT%{_sysconfdir}/httpd/conf.d \
    $RPM_BUILD_ROOT%{_sbindir}
install -pm 755 src/.libs/mod_repudiator.so $RPM_BUILD_ROOT%{_libdir}/httpd/modules/
install -pm 644 conf/mod_repudiator.conf $RPM_BUILD_ROOT%{_sysconfdir}/httpd/conf.d/
install -pm 755 tools/repudiator-token $RPM_BUILD_ROOT%{_sbindir}/
# Cache of the revocation list (RepudiatorTokenRevokeCache), written by the daemon as the httpd user
install -d -m 750 $RPM_BUILD_ROOT%{_sharedstatedir}/mod_repudiator


%clean
rm -rf $RPM_BUILD_ROOT


%files
%defattr(-,root,root,-)
%config(noreplace) %{_sysconfdir}/httpd/conf.d/*
%{_libdir}/httpd/modules/*
%{_sbindir}/repudiator-token
%dir %attr(0750,apache,apache) %{_sharedstatedir}/mod_repudiator


%changelog
* Wed May 7 2025 René Adler - 0.1.0
- Initial packaging.