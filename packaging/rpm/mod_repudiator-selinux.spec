%global selinuxtype targeted
%global modulename  repudiator

Name:           mod_repudiator-selinux
Version:        0.0.0
Release:        1%{?dist}
Summary:        SELinux policy module for the daemon of mod_repudiator and repudiator-statd

License:        GPLv2+
URL:            https://github.com/adlerre/mod_repudiator
# The source tarball of mod_repudiator, created by the workflow
Source0:        mod_repudiator-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  selinux-policy-devel
BuildRequires:  bzip2
Requires:       selinux-policy-%{selinuxtype}
Requires(post): selinux-policy-%{selinuxtype}
# semanage, to remove the port labels on uninstall
Requires(postun): policycoreutils-python-utils
%{?selinux_requires}

%description
Adds the port type repudiator_port_t and allows httpd to bind UDP sockets to
it, for the peer exchange of mod_repudiator (RepudiatorPeerListen), and the port
type repudiator_stats_port_t, to which httpd may connect, for the statistics
export (RepudiatorStatsServer). It also confines the statistics server
repudiator-statd in the domain repudiator_statd_t and adds the port type
repudiator_statd_api_port_t for its API, to which httpd may connect. Label
the ports after the installation:

  semanage port -a -t repudiator_port_t -p udp <port>
  semanage port -a -t repudiator_stats_port_t -p tcp <port>
  semanage port -a -t repudiator_statd_api_port_t -p tcp <port>

%prep
%autosetup -n mod_repudiator-%{version}

%build
cd packaging/selinux
make -f %{_datadir}/selinux/devel/Makefile %{modulename}.pp
bzip2 -9 %{modulename}.pp

%install
install -D -pm 644 packaging/selinux/%{modulename}.pp.bz2 \
    %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%pre
%selinux_relabel_pre -s %{selinuxtype}

%post
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%postun
if [ $1 -eq 0 ]; then
    # The module can't be removed while a port is labeled with its type
    semanage port -l -C 2>/dev/null \
        | awk '($1 == "repudiator_port_t" || $1 == "repudiator_stats_port_t" || $1 == "repudiator_statd_api_port_t") &&
               ($2 == "udp" || $2 == "tcp") {
                   gsub(",", " "); for (i = 3; i <= NF; i++) print $2, $i }' \
        | while read -r proto port; do semanage port -d -p "$proto" "$port" || :; done
    %selinux_modules_uninstall -s %{selinuxtype} %{modulename}
fi

%posttrans
%selinux_relabel_post -s %{selinuxtype}

%files
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
%ghost %verify(not md5 size mode mtime) %{_sharedstatedir}/selinux/%{selinuxtype}/active/modules/200/%{modulename}


%changelog
