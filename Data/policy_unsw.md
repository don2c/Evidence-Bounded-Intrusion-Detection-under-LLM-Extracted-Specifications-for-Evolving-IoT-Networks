# Network Access Policy, UNSW-NB15 Testbed (semi-synthetic)

**D-1** [v1] (definition) The Client network is 59.166.0.0/24. The Server network is 149.171.126.0/24. The External Peer network is 175.45.176.0/24. The Infrastructure segment covers 10.40.0.0/16 and 192.168.241.0/24. The Multicast group range is 224.0.0.0/24.

**D-2** [v1] (definition) A connection is identified by its initiating network, destination, transport protocol, and destination service or port.

**G-1** [v1] Any connection not permitted by a clause of this policy or by an approved change record is denied.

**P-1** [v1] The Client network may initiate TCP connections to hosts 149.171.126.0, 149.171.126.1, 149.171.126.2, 149.171.126.3, 149.171.126.4, 149.171.126.5, 149.171.126.6, 149.171.126.7, 149.171.126.8 and 149.171.126.9 for FTP control, FTP data, HTTP, IMAP (port 143), FTP (port 21), SSH (port 22), SMTP (port 25), HTTP (port 80), any registered port (1024 to 49151), any dynamic port (49152 to 65535), SMTP and SSH.

**P-2** [v1] The Client network may initiate UDP connections to hosts 149.171.126.0, 149.171.126.1, 149.171.126.2, 149.171.126.3, 149.171.126.4, 149.171.126.5, 149.171.126.6, 149.171.126.7, 149.171.126.8 and 149.171.126.9 for DNS, RPC portmapper (port 111), DNS (port 53), any registered port (1024 to 49151) and any dynamic port (49152 to 65535).

**P-3** [v1] The External Peer network may initiate TCP connections to host 149.171.126.18 for PPTP (port 1723).

**P-4** [v1] The External Peer network may initiate TCP connections to hosts 149.171.126.10 and 149.171.126.13 for BGP (port 179).

**P-5** [v1] The External Peer network may initiate TCP connections to host 149.171.126.12 for BGP (port 179), MySQL (port 3306) and HTTP (port 80).

**P-6** [v1] The External Peer network may initiate TCP connections to host 149.171.126.11 for BGP (port 179) and SMB (port 445).

**P-7** [v1] The External Peer network may initiate TCP connections to host 149.171.126.14 for BGP (port 179), SMB (port 445) and HTTP (port 80).

**P-8** [v1] The External Peer network may initiate TCP connections to host 149.171.126.15 for BGP (port 179) and HTTP (port 80).

**P-9** [v1] The External Peer network may initiate TCP connections to host 149.171.126.17 for BGP (port 179), AJP (port 8009), HTTP management (port 8089) and any dynamic port (49152 to 65535).

**P-10** [v1] The External Peer network may initiate TCP connections to host 149.171.126.19 for iSCSI (port 860).

**P-11** [v1] The External Peer network may initiate TCP connections to host 149.171.126.16 for any dynamic port (49152 to 65535).

**P-12** [v1] The External Peer network may initiate UDP connections to hosts 149.171.126.11 and 149.171.126.17 for syslog (port 514).

**P-13** [v1] The External Peer network may initiate UDP connections to hosts 149.171.126.12 and 149.171.126.13 for syslog (port 514) and RIP (port 520).

**P-14** [v1] The External Peer network may initiate UDP connections to hosts 149.171.126.10, 149.171.126.15 and 149.171.126.18 for RIP (port 520).

**P-15** [v1] The Infrastructure segment may initiate ARP connections to the Infrastructure segment for port 0.

**P-16** [v1] The Infrastructure segment may initiate ICMP connections to the Infrastructure segment for any dynamic port (49152 to 65535).

**P-17** [v1] The Infrastructure segment may initiate OSPF connections to the Multicast group range for port 0.

**P-18** [v1] The Server network may initiate TCP connections to the Client network for any registered port (1024 to 49151) and any dynamic port (49152 to 65535).

**P-19** [v1] The Server network may initiate UDP connections to the External Peer network for DNS and IAX2 (port 4569).

**P-20** [v1] The Server network may initiate UDP connections to the Client network for any registered port (1024 to 49151) and any dynamic port (49152 to 65535).

**CR-2015-02-18-1** [v2] Approved change, effective from policy version 2: The External Peer network may initiate IGMP connections to the Multicast group range for port 0.

**CR-2015-02-18-2** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.19 for FTP control, HTTP, MS-RPC (port 135), PPTP (port 1723), BGP (port 179), SMB (port 445), AJP (port 8009) and any dynamic port (49152 to 65535).

**CR-2015-02-18-3** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.11 for FTP control, HTTP, MS-RPC (port 135), PPTP (port 1723), MySQL (port 3306), HTTP management (port 8089) and any dynamic port (49152 to 65535).

**CR-2015-02-18-4** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.10 for FTP control, HTTP, MS-RPC (port 135), PPTP (port 1723), SMB (port 445) and HTTP (port 80).

**CR-2015-02-18-5** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.18 for FTP control, HTTP, MS-RPC (port 135), BGP (port 179), iSCSI (port 3260), MySQL (port 3306), SMB (port 445), HTTP (port 80), HTTP management (port 8089) and any dynamic port (49152 to 65535).

**CR-2015-02-18-6** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.16 for FTP control, HTTP, MS-RPC (port 135), BGP (port 179), SMB (port 445), HTTP (port 80), AJP (port 8009), HTTP alternate (port 8088) and iSCSI (port 860).

**CR-2015-02-18-7** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.13 for FTP control, HTTP, MS-RPC (port 135), MySQL (port 3306), SMB (port 445), AJP (port 8009), HTTP management (port 8089), iSCSI (port 860), any dynamic port (49152 to 65535) and SSH.

**CR-2015-02-18-8** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.15 for FTP control, HTTP, PPTP (port 1723), iSCSI (port 3260), SMB (port 445), iSCSI (port 860), any dynamic port (49152 to 65535) and SSH.

**CR-2015-02-18-9** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.17 for FTP control, HTTP, PPTP (port 1723), MySQL (port 3306), SMB (port 445) and HTTP (port 80).

**CR-2015-02-18-10** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.12 for FTP control, MS-RPC (port 135), PPTP (port 1723) and SMB (port 445).

**CR-2015-02-18-11** [v2] Approved change, effective from policy version 2: The External Peer network may initiate TCP connections to host 149.171.126.14 for HTTP, MS-RPC (port 135), PPTP (port 1723), MySQL (port 3306) and AJP (port 8009).

**CR-2015-02-18-12** [v2] Approved change, effective from policy version 2: The External Peer network may initiate UDP connections to hosts 149.171.126.10, 149.171.126.15 and 149.171.126.18 for syslog (port 514).

**CR-2015-02-18-13** [v2] Approved change, effective from policy version 2: The External Peer network may initiate UDP connections to hosts 149.171.126.14, 149.171.126.16 and 149.171.126.19 for syslog (port 514) and RIP (port 520).

**CR-2015-02-18-14** [v2] Approved change, effective from policy version 2: The External Peer network may initiate UDP connections to hosts 149.171.126.11 and 149.171.126.17 for RIP (port 520).

**CR-2015-02-18-15** [v2] Approved change, effective from policy version 2: The Infrastructure segment may initiate ICMP connections to the External Peer network for port 0.

**CR-2015-02-18-16** [v2] Approved change, effective from policy version 2: The Infrastructure segment may initiate TCP connections to the Infrastructure segment for any registered port (1024 to 49151).

**CR-2015-02-18-17** [v2] Approved change, effective from policy version 2: The Infrastructure segment may initiate UDP connections to the Infrastructure segment for DNS and NetBIOS datagram (port 138).

**CR-2015-02-18-18** [v2] Approved change, effective from policy version 2: The Server network may initiate TCP connections to the External Peer network for FTP data.

