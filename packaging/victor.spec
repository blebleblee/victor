%global _build_id_links none
%global debug_package %{nil}
%global __os_install_post %{nil}

Name:           victor
Version:        %{victor_version}
Release:        %{?victor_release}%{!?victor_release:1}%{?dist}
Summary:        DevOps CLI for BIND9, ISC DHCP, and AdGuard Home configs
License:        MIT
URL:            https://github.com/example/victor
BuildArch:      x86_64
AutoReqProv:    no

%description
Victor is a GitOps-first CLI tool for auditing, reconciling, generating, and
safely deploying BIND9 + ISC DHCP + AdGuard Home configurations across dual
SLES 15 servers. Packaged with a self-contained Python 3.12 runtime under
/usr/lib/victor with no external system Python module dependencies.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/usr/lib %{buildroot}/usr/bin \
         %{buildroot}%{_datadir}/doc/victor \
         %{buildroot}%{_datadir}/licenses/victor
cp -a %{bundle_dir} %{buildroot}/usr/lib/victor
ln -s ../lib/victor/bin/victor %{buildroot}/usr/bin/victor
install -m 0644 %{sudoers_file} %{buildroot}%{_datadir}/doc/victor/victor.sudoers
install -m 0644 %{license_file} %{buildroot}%{_datadir}/licenses/victor/LICENSE

%files
%defattr(-,root,root,-)
/usr/lib/victor
/usr/bin/victor
%doc %{_datadir}/doc/victor/victor.sudoers
%license %{_datadir}/licenses/victor/LICENSE
