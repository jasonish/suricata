Name:           suricata
Version:        %{suricata_version}
Release:        0.1.dev%{?dist}
Summary:        Suricata network intrusion detection engine
License:        GPL-2.0-only
URL:            https://suricata.io/
Source0:        suricata-root.tar.gz

# Package the already-built distribution-native image. The Cargo jobs
# separately archive the source tree and verify the release manifest.
%global debug_package %{nil}

%description
Suricata network inspection engine, control utilities and embedding library.

%install
mkdir -p %{buildroot}
tar -C %{buildroot} -xzf %{SOURCE0}
# The service creates the volatile runtime directory when it starts.
rmdir %{buildroot}/var/run/suricata

%check
%{buildroot}/usr/bin/suricata --build-info

%files
%config(noreplace) /etc/suricata
%config(noreplace) /etc/logrotate.d/suricata
/usr/bin/suricata
/usr/bin/suricatactl
/usr/bin/suricatasc
/usr/bin/libsuricata-config
/usr/lib/libsuricata_embed.so
/usr/lib/libsuricata_embed.a
/usr/lib/systemd/system/suricata.service
/usr/include/suricata
/usr/share/suricata
/var/lib/suricata
/var/log/suricata
