%global _build_id_links none
%global debug_package %{nil}

Name:           victor
Version:        %{victor_version}
Release:        1%{?dist}
Summary:        DevOps CLI for BIND9, ISC DHCP, and AdGuard Home configs
License:        MIT
URL:            https://github.com/example/victor
AutoReqProv:    no

%description
Victor is a GitOps-first CLI tool for auditing, reconciling, generating, and
safely deploying BIND9 + ISC DHCP + AdGuard Home configurations across dual
SLES 15 servers. Packaged with a self-contained Python 3.12 runtime under
/usr/lib/victor with no external system Python module dependencies.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/usr/lib %{buildroot}/usr/bin %{buildroot}%{_datadir}/doc/victor
cp -a %{bundle_dir} %{buildroot}/usr/lib/victor
ln -s ../lib/victor/bin/victor %{buildroot}/usr/bin/victor
install -m 0644 %{sudoers_file} %{buildroot}%{_datadir}/doc/victor/victor.sudoers

%files
%defattr(-,root,root,-)
/usr/lib/victor
/usr/bin/victor
%doc %{_datadir}/doc/victor/victor.sudoers
