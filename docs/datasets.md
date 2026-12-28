# Datasets
Source: https://github.com/OTRF/Security-Datasets (kept outside this repo)
Commit: d9d40ef123d2c87d5d3df28c96bcab4f0faccc87
Licence: MIT, Copyright (c) 2021 Open Threat Research Forge

| Set | Use | Checked |
|---|---|---|
| APT29 day 1, host JSON | Development: attack chain | 196081 records, 4 hosts, UtcTime 2020-05-02 02:55:23 to 03:28:17 |
| APT29 day 2, host JSON | Held out: no rules written from it | Extracted and overlap-tested only |
| empire_psexec_dcerpc_tcp_svcctl, host and pcap | Time reconciliation, corroboration | 8 Sysmon 3 events, 12 Zeek conns, 11 matched pairs within 5 s, median offset -0.507 s |

APT29 day 1 and day 2 Zeek logs showed no consistent offset to their host logs, so they are not paired.
Zeek image for PsExec: zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366

auditd: https://github.com/splunk/attack_data (Apache-2.0), files filtered by record type, kept outside this repo.

syslog: Loghub OpenSSH_2k and Linux_2k (research/academic use, cite the Loghub paper), kept outside this repo.

Entra sign-ins: splunk/attack_data T1110.003 (Apache-2.0), two files of 31 records, kept outside this repo.
