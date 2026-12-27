Dropping Privileges After Startup
=================================

Follow :doc:`../install` to build the application. The Unix implementation
uses the operating system's user and group APIs. Dropping privileges in the
Cargo build requires no libcap-ng build option.

Now, when you run Suricata, tell it what user and/or group you want it
to run as after startup with the --user and --group options.
e.g. (this assumes a 'suri' user and group):

::

  suricata -D -i eth0 --user=suri --group=suri

You will also want to make sure your user/group permissions are set so
Suricata can still write to its log files which are usually located in
/var/log/suricata.

::

  mkdir -p /var/log/suricata
  chown -R root:suri /var/log/suricata
  chmod -R 775 /var/log/suricata

