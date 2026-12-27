Endace DAG
==========

The direct Endace DAG capture backend is unavailable in the Cargo build.
Use ``suricata --build-info`` to check for DAG support. Offline ERF replay
and direct capture are separate features.

The following startup example requires a reference build with DAG enabled.

::

  suricata -c suricata.yaml --dag 0:0


Started up!

::


  [5570] 10/7/2012 -- 13:52:30 - (source-erf-dag.c:262) <Info> (ReceiveErfDagThreadInit) -- Attached and started stream: 0 on DAG: /dev/dag0
  [5570] 10/7/2012 -- 13:52:30 - (source-erf-dag.c:288) <Info> (ReceiveErfDagThreadInit) -- Starting processing packets from stream: 0 on DAG: /dev/dag0
