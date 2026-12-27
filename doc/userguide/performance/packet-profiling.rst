Packet Profiling
================

In this guide will be explained how to enable packet profiling and use
it with the most recent code of Suricata on Ubuntu. It is based on the
assumption that you have already installed Suricata once from the GIT
repository.

Packet profiling is convenient in case you would like to know how long
packets take to be processed. It is a way to figure out why certain
packets are being processed quicker than others, and this way a good
tool for developing Suricata.

Check the profiling support in ``suricata --build-info``. The Cargo release
has packet profiling disabled. The examples below describe a reference
build with packet profiling enabled.

Find a folder in which you have pcaps. If you do not have pcaps yet,
you can get these with Wireshark. See `Sniffing Packets with Wireshark
<https://redmine.openinfosecfoundation.org/projects/suricata/wiki/Sniffing_Packets_with_Wireshark>`_.

Go to the directory of your pcaps. For example:

::

  cd  ~/Desktop

With the ls command you can see the content of the folder.  Choose a
folder and a pcap file

for example:

::

  cd ~/Desktop/2011-05-05

Run Suricata with that pcap:

::

  suricata -c /etc/suricata/suricata.yaml -r log.pcap.(followed by the number/name of your pcap)

for example:

::

  suricata -c /etc/suricata/suricata.yaml -r log.pcap.1304589204
