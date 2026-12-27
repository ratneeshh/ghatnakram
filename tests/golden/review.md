# Golden fixtures: check each normalized value against its raw record

## sysmon 1: Process Activity / Launch

Raw:
```json
{
 "ParentProcessGuid": "{47ab858c-dac4-5eac-f202-000000000400}",
 "SourceModuleName": "eventlog",
 "Product": "-",
 "@version": "1",
 "host": "wec.internal.cloudapp.net",
 "Description": "-",
 "ParentCommandLine": "C:\\windows\\Explorer.EXE",
 "Domain": "NT AUTHORITY",
 "LogonId": "0x3731f3",
 "UtcTime": "2020-05-02 02:55:56.157",
 "SourceModuleType": "im_msvistalog",
 "IntegrityLevel": "Medium",
 "@timestamp": "2020-05-02T02:55:57.730Z",
 "SeverityValue": 2,
 "TerminalSessionId": "2",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "FileVersion": "-",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
 "port": 60737,
 "EventID": 1,
 "tags": [
  "mordorDataset"
 ],
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "Task": 1,
 "EventReceivedTime": "2020-05-01 22:55:57",
 "ThreadID": 4588,
 "CommandLine": "\"C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr\" /S",
 "CurrentDirectory": "C:\\ProgramData\\victim\\",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346422,
 "LogonGuid": "{47ab858c-dabe-5eac-f331-370000000000}",
 "ParentProcessId": "4440",
 "Version": 5,
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "ParentImage": "C:\\Windows\\explorer.exe",
 "Image": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "Company": "-",
 "ProcessId": "8524",
 "User": "DMEVALS\\pbeesly",
 "OriginalFileName": "-",
 "Hashes": "SHA1=4B7FA56A4E85F88B98D11A6E018698AE3FBA5E62,MD5=9D1C5EF38E6073661C74660B3A71A76E,SHA256=0DF38A55D940F498478EB03683C94D4584236E100125B526A67650BA54DF4AE4,IMPHASH=F00447512A354E59D39D2818AABA4A17",
 "EventTime": "2020-05-01 22:55:56"
}
```
Normalized:
```json
{
 "event_id": "5013a6a1-2983-5bcc-80c2-b415c300fb31",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "71e350f96c61a3ae0db768a089240e6c08f8439302520bcae9cd58ab4173e412",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:56.157",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:56.157Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Launch",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x3731f3",
 "process.uid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "process.pid": 8524,
 "process.path": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "process.command_line": "\"C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr\" /S",
 "process.parent_uid": "{47ab858c-dac4-5eac-f202-000000000400}",
 "process.parent_pid": 4440,
 "process.parent_path": "C:\\Windows\\explorer.exe",
 "file.hashes": {
  "sha1": "4b7fa56a4e85f88b98d11a6e018698ae3fba5e62",
  "md5": "9d1c5ef38e6073661c74660b3a71a76e",
  "sha256": "0df38a55d940f498478eb03683c94d4584236e100125b526a67650ba54df4ae4",
  "imphash": "f00447512a354e59d39d2818aaba4a17"
 }
}
```

## sysmon 2: Process Activity / Open

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:23",
 "port": 60737,
 "SourceThreadId": "504",
 "EventID": 10,
 "TargetProcessId": "2092",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceImage": "C:\\windows\\system32\\svchost.exe",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "TargetImage": "C:\\windows\\System32\\svchost.exe",
 "host": "wec.internal.cloudapp.net",
 "Task": 10,
 "ThreadID": 4396,
 "EventReceivedTime": "2020-05-01 22:55:26",
 "CallTrace": "C:\\windows\\SYSTEM32\\ntdll.dll+9c584|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+222a3|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+1a172|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+19e3b|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+19318|C:\\windows\\SYSTEM32\\ntdll.dll+3089d|C:\\windows\\SYSTEM32\\ntdll.dll+34634|C:\\windows\\System32\\KERNEL32.DLL+17bd4|C:\\windows\\SYSTEM32\\ntdll.dll+6ced1",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:55:23.551",
 "Keywords": -9223372036854775808,
 "RecordNumber": 138294,
 "SourceProcessId": "900",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:26.493Z",
 "SeverityValue": 2,
 "Version": 3,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "GrantedAccess": "0x1000",
 "SourceProcessGUID": "{6bbf237a-cafb-5eac-1000-000000000400}",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "TargetProcessGUID": "{6bbf237a-cb97-5eac-6202-000000000400}",
 "ProcessId": "900",
 "Hostname": "UTICA.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3496,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "75d7b059-8f6c-574f-9506-cd81dff8bbbd",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "b17d5a08c41899e5aa078640f011792118df846fdfeb5965f49615612efd8c63",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:23.551",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:23.551Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Open",
 "sensor_id": "sysmon",
 "host": "UTICA.dmevals.local",
 "process.uid": "{6bbf237a-cafb-5eac-1000-000000000400}",
 "process.pid": 900,
 "process.path": "C:\\windows\\system32\\svchost.exe",
 "target.process.uid": "{6bbf237a-cb97-5eac-6202-000000000400}",
 "target.process.pid": 2092,
 "target.process.path": "C:\\windows\\System32\\svchost.exe",
 "access_mask": "0x1000"
}
```

## sysmon 3: File System Activity / Create

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:28",
 "port": 60737,
 "TargetFilename": "C:\\Windows\\ServiceState\\EventLog\\Data\\lastalive1.dat",
 "EventID": 11,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 11,
 "ThreadID": 4224,
 "EventReceivedTime": "2020-05-01 22:55:30",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:55:28.893",
 "Keywords": -9223372036854775808,
 "RecordNumber": 332568,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:30.540Z",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{5aa8ec29-cada-5eac-2700-000000000400}",
 "CreationUtcTime": "2020-05-02 01:21:27.463",
 "Image": "C:\\windows\\System32\\svchost.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "1560",
 "Hostname": "NASHUA.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3428,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "3e7f2fc1-57ea-5bd9-919b-b8f4c9f22778",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "774923534f4ca41910dd20d2b64cc01015a9c587d0fad447cc3777066602a970",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:28.893",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:28.893Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "File System Activity",
 "class_uid": 1001,
 "activity": "Create",
 "sensor_id": "sysmon",
 "host": "NASHUA.dmevals.local",
 "process.uid": "{5aa8ec29-cada-5eac-2700-000000000400}",
 "process.pid": 1560,
 "process.path": "C:\\windows\\System32\\svchost.exe",
 "file.path": "C:\\Windows\\ServiceState\\EventLog\\Data\\lastalive1.dat",
 "file.created": "2020-05-02T01:21:27.463Z"
}
```

## sysmon 4: Registry Value Activity / Set

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:29",
 "port": 60737,
 "SourceModuleName": "eventlog",
 "EventID": 13,
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 13,
 "ThreadID": 4224,
 "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\Config\\LastKnownGoodTime",
 "EventReceivedTime": "2020-05-01 22:55:31",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:55:29.635",
 "Keywords": -9223372036854775808,
 "RecordNumber": 332573,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:31.545Z",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{5aa8ec29-cae0-5eac-4c00-000000000400}",
 "Details": "QWORD (0x01d6202d-0x23915fdf)",
 "Image": "C:\\windows\\system32\\svchost.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "3340",
 "Hostname": "NASHUA.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3428,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "e2fe26b7-8eab-5e82-a917-a825ab5a89b9",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "acfd10a1b99f0d20badd42d59f388fbd876b3b7ebdec8abc2ca618dd084ce1b1",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:29.635",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:29.635Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Registry Value Activity",
 "class_uid": 201002,
 "activity": "Set",
 "sensor_id": "sysmon",
 "host": "NASHUA.dmevals.local",
 "process.uid": "{5aa8ec29-cae0-5eac-4c00-000000000400}",
 "process.pid": 3340,
 "process.path": "C:\\windows\\system32\\svchost.exe",
 "registry.key": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\Config\\LastKnownGoodTime",
 "registry.value": "QWORD (0x01d6202d-0x23915fdf)"
}
```

## sysmon 5: File System Activity / Set Attributes

Raw:
```json
{
 "EventTime": "2020-05-01 22:58:44",
 "port": 60737,
 "TargetFilename": "C:\\Users\\pbeesly\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\CustomDestinations\\5EQE4KYWW5ZA67CARNYB.temp",
 "EventID": 2,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 2,
 "ThreadID": 4588,
 "EventReceivedTime": "2020-05-01 22:58:47",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:58:44.761",
 "Keywords": -9223372036854775808,
 "RecordNumber": 349409,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:58:47.149Z",
 "SeverityValue": 2,
 "Version": 4,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e1e4-5eac-b803-000000000400}",
 "CreationUtcTime": "2020-05-02 02:44:15.492",
 "Image": "C:\\windows\\system32\\WindowsPowerShell\\v1.0\\PowerShell.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "2976",
 "PreviousCreationUtcTime": "2020-05-02 02:58:44.746",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "20116a5d-aa17-5e6a-a5c2-e6d199b94939",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "cd083b2cce0103a6700ff792369958cbd7938464226985bb3322f83325a23aa6",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:58:44.761",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:58:44.761Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "File System Activity",
 "class_uid": 1001,
 "activity": "Set Attributes",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e1e4-5eac-b803-000000000400}",
 "process.pid": 2976,
 "process.path": "C:\\windows\\system32\\WindowsPowerShell\\v1.0\\PowerShell.exe",
 "file.path": "C:\\Users\\pbeesly\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\CustomDestinations\\5EQE4KYWW5ZA67CARNYB.temp",
 "file.created": "2020-05-02T02:44:15.492Z",
 "file.previous_created": "2020-05-02T02:58:44.746Z"
}
```

## sysmon 6: DNS Activity / Query

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:01",
 "port": 60737,
 "SourceModuleName": "eventlog",
 "EventID": 22,
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "QueryName": "SCRANTON",
 "host": "wec.internal.cloudapp.net",
 "Task": 22,
 "ThreadID": 4600,
 "EventReceivedTime": "2020-05-01 22:56:03",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:56:00.762",
 "QueryResults": "fe80::e57e:d29d:b33d:4b45;::ffff:10.0.1.4;",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346534,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:03.790Z",
 "SeverityValue": 2,
 "Version": 5,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "QueryStatus": "0",
 "Image": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "8524",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "d907c12f-0218-5fc3-8e8e-d97942a8ed81",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "6b21c23a87cbe41029b4efa25251152dae2d2348219de05a9373caa7c3b9688e",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:56:00.762",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:56:00.762Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "DNS Activity",
 "class_uid": 4003,
 "activity": "Query",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "process.pid": 8524,
 "process.path": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "dns.query": "SCRANTON",
 "dns.answers_text": "fe80::e57e:d29d:b33d:4b45;::ffff:10.0.1.4;",
 "dns.status": "0"
}
```

## sysmon 7: File System Activity / Delete

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:15",
 "port": 60737,
 "TargetFilename": "C:\\Users\\pbeesly\\AppData\\Local\\Temp\\__PSScriptPolicyTest_0gslifez.da2.ps1",
 "EventID": 23,
 "Hashes": "SHA1=6AB83620379FC69F80C0242105DDFFD7D98D5D9D,MD5=D17FE0A3F47BE24A6453E9EF58C94641,SHA256=96AD1146EB96877EAB5942AE0736B82D8B5E2039A80D3D6932665C1A4C87DCF7,IMPHASH=00000000000000000000000000000000",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 23,
 "ThreadID": 4588,
 "EventReceivedTime": "2020-05-01 22:56:16",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:56:15.000",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346839,
 "Archived": "true",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:17.013Z",
 "SeverityValue": 2,
 "Version": 5,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e14e-5eac-ac03-000000000400}",
 "IsExecutable": "false",
 "Image": "C:\\windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "5944",
 "User": "DMEVALS\\pbeesly",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "9f4bb377-3ecc-5da1-874c-bdf8dcd27d9f",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "dd5199977acbb3a961d356b9fc1a2f3e523eddda322448232e0bcbd94b4203ee",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:56:15.000",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:56:15.000Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "File System Activity",
 "class_uid": 1001,
 "activity": "Delete",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e14e-5eac-ac03-000000000400}",
 "process.pid": 5944,
 "process.path": "C:\\windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "user": "DMEVALS\\pbeesly",
 "file.path": "C:\\Users\\pbeesly\\AppData\\Local\\Temp\\__PSScriptPolicyTest_0gslifez.da2.ps1",
 "file.hashes": {
  "sha1": "6ab83620379fc69f80c0242105ddffd7d98d5d9d",
  "md5": "d17fe0a3f47be24a6453e9ef58c94641",
  "sha256": "96ad1146eb96877eab5942ae0736b82d8b5e2039a80d3d6932665c1a4c87dcf7",
  "imphash": "00000000000000000000000000000000"
 }
}
```

## sysmon 8: Network Activity / Open

Raw:
```json
{
 "DestinationIsIpv6": "false",
 "SourceModuleName": "eventlog",
 "@version": "1",
 "DestinationHostname": "-",
 "DestinationIp": "172.18.39.2",
 "host": "wec.internal.cloudapp.net",
 "DestinationPortName": "-",
 "DestinationPort": "63466",
 "Domain": "NT AUTHORITY",
 "SourceIsIpv6": "false",
 "UtcTime": "2020-05-02 02:55:25.828",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:28.511Z",
 "SeverityValue": 2,
 "Initiated": "false",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{32aa854b-c662-5eac-5a00-000000000300}",
 "Protocol": "udp",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "Hostname": "NEWYORK.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3968,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
 "port": 60737,
 "EventID": 3,
 "tags": [
  "mordorDataset"
 ],
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "Task": 3,
 "EventReceivedTime": "2020-05-01 22:55:28",
 "ThreadID": 4232,
 "SourceIp": "10.0.0.4",
 "SourcePortName": "-",
 "Keywords": -9223372036854775808,
 "RecordNumber": 250911,
 "Version": 5,
 "SourcePort": "53",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "SourceHostname": "-",
 "Image": "C:\\Windows\\System32\\dns.exe",
 "ProcessId": "3960",
 "User": "NT AUTHORITY\\SYSTEM",
 "EventTime": "2020-05-01 22:55:26"
}
```
Normalized:
```json
{
 "event_id": "9bfe0146-0473-5ee1-a375-fe9e024aea28",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "d5bf87d994e0abb8d77eea24f4318a2e50b646a0a3bbeb908550037c993cd06d",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:25.828",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:25.828Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Open",
 "sensor_id": "sysmon",
 "host": "NEWYORK.dmevals.local",
 "user": "NT AUTHORITY\\SYSTEM",
 "process.uid": "{32aa854b-c662-5eac-5a00-000000000300}",
 "process.pid": 3960,
 "process.path": "C:\\Windows\\System32\\dns.exe",
 "src.ip": "10.0.0.4",
 "src.port": 53,
 "dst.ip": "172.18.39.2",
 "dst.port": 63466,
 "network.protocol": "udp",
 "network.initiated": "false"
}
```

## sysmon 9: Process Activity / Terminate

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:28",
 "port": 60737,
 "SourceModuleName": "eventlog",
 "EventID": 5,
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 5,
 "ThreadID": 4588,
 "EventReceivedTime": "2020-05-01 22:55:30",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:55:28.947",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346393,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:30.546Z",
 "SeverityValue": 2,
 "Version": 3,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-de75-5eac-6b03-000000000400}",
 "Image": "C:\\Windows\\System32\\svchost.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "9204",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "3530caf4-7d55-5050-88dc-490c8181a04f",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "969ce7d2a7ab8a2212493324fe7cacfa0cb133a327b135f50c51d14c1e3f812c",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:28.947",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:28.947Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Terminate",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-de75-5eac-6b03-000000000400}",
 "process.pid": 9204,
 "process.path": "C:\\Windows\\System32\\svchost.exe"
}
```

## sysmon 10: Module Activity / Load

Raw:
```json
{
 "SourceModuleName": "eventlog",
 "ImageLoaded": "C:\\Windows\\System32\\wmidcom.dll",
 "Product": "Microsoft\u00ae Windows\u00ae Operating System",
 "@version": "1",
 "SignatureStatus": "Valid",
 "host": "wec.internal.cloudapp.net",
 "Description": "WMI",
 "Domain": "NT AUTHORITY",
 "Signature": "Microsoft Windows",
 "UtcTime": "2020-05-02 02:55:32.292",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:34.574Z",
 "SeverityValue": 2,
 "Signed": "true",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{32aa854b-cba6-5eac-3503-000000000300}",
 "FileVersion": "10.0.17763.1 (WinBuild.160101.0800)",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "Hostname": "NEWYORK.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3968,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
 "port": 60737,
 "EventID": 7,
 "tags": [
  "mordorDataset"
 ],
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "Task": 7,
 "EventReceivedTime": "2020-05-01 22:55:34",
 "ThreadID": 4236,
 "Keywords": -9223372036854775808,
 "RecordNumber": 250912,
 "Version": 3,
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "Image": "C:\\Windows\\System32\\svchost.exe",
 "Company": "Microsoft Corporation",
 "ProcessId": "1992",
 "OriginalFileName": "wmidcom.dll",
 "Hashes": "SHA1=4C7308C2A323D850C3E5DCB88A32A1C7DF9CBE4F,MD5=A9BC5F3E3C6406C3C5ABE804FBF7BC76,SHA256=A0177FD4B7690A680E5EAC9BDC78E21117B523622607BCA47305EB74984CF901,IMPHASH=8461651332BA942E21A64DBF3E9E80F8",
 "EventTime": "2020-05-01 22:55:32"
}
```
Normalized:
```json
{
 "event_id": "ef3f2ebd-89ab-5b70-909c-6cd1ff5baa72",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "e557e30bc5c256aaf61c63d615bdf4892e26aaffd3a8971bf51c1e5df55c88dc",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:32.292",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:32.292Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Module Activity",
 "class_uid": 1005,
 "activity": "Load",
 "sensor_id": "sysmon",
 "host": "NEWYORK.dmevals.local",
 "process.uid": "{32aa854b-cba6-5eac-3503-000000000300}",
 "process.pid": 1992,
 "process.path": "C:\\Windows\\System32\\svchost.exe",
 "module.path": "C:\\Windows\\System32\\wmidcom.dll",
 "file.hashes": {
  "sha1": "4c7308c2a323d850c3e5dcb88a32a1c7df9cbe4f",
  "md5": "a9bc5f3e3c6406c3c5abe804fbf7bc76",
  "sha256": "a0177fd4b7690a680e5eac9bdc78e21117b523622607bca47305eb74984cf901",
  "imphash": "8461651332ba942e21a64dbf3e9e80f8"
 },
 "module.signed": "true",
 "module.signature": "Microsoft Windows",
 "module.signature_status": "Valid"
}
```

## sysmon 11: Process Activity / Inject

Raw:
```json
{
 "EventTime": "2020-05-01 23:05:16",
 "port": 60737,
 "SourceModuleName": "eventlog",
 "EventID": 8,
 "TargetProcessId": "736",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "TargetImage": "C:\\Windows\\System32\\lsass.exe",
 "host": "wec.internal.cloudapp.net",
 "Task": 8,
 "ThreadID": 4588,
 "StartAddress": "0x00000117610E0000",
 "StartModule": "-",
 "EventReceivedTime": "2020-05-01 23:05:17",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 03:05:16.623",
 "Keywords": -9223372036854775808,
 "RecordNumber": 364600,
 "SourceProcessId": "2976",
 "TargetProcessGuid": "{47ab858c-cad9-5eac-0c00-000000000400}",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T03:05:17.686Z",
 "NewThreadId": "912",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "SourceProcessGuid": "{47ab858c-e1e4-5eac-b803-000000000400}",
 "StartFunction": "-",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "2976",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "42ac1712-c94b-52df-b3fe-5db99e21242f",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "ecf63e1993afe771bf41e05a23dc410c2549372709513b10a12fc9cdf00bba52",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 03:05:16.623",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T03:05:16.623Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Inject",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e1e4-5eac-b803-000000000400}",
 "process.pid": 2976,
 "process.path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "target.process.uid": "{47ab858c-cad9-5eac-0c00-000000000400}",
 "target.process.pid": 736,
 "target.process.path": "C:\\Windows\\System32\\lsass.exe",
 "thread.start_address": "0x00000117610E0000"
}
```

## sysmon 12: Process Activity / Launch

Raw:
```json
{
 "ParentProcessGuid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "SourceModuleName": "eventlog",
 "Product": "Microsoft\u00ae Windows\u00ae Operating System",
 "@version": "1",
 "host": "wec.internal.cloudapp.net",
 "Description": "Console Window Host",
 "ParentCommandLine": "\"C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr\" /S",
 "Domain": "NT AUTHORITY",
 "LogonId": "0x3731f3",
 "UtcTime": "2020-05-02 02:56:04.494",
 "SourceModuleType": "im_msvistalog",
 "IntegrityLevel": "Medium",
 "@timestamp": "2020-05-02T02:56:05.822Z",
 "SeverityValue": 2,
 "TerminalSessionId": "2",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e144-5eac-aa03-000000000400}",
 "FileVersion": "10.0.18362.1 (WinBuild.160101.0800)",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
 "port": 60737,
 "EventID": 1,
 "tags": [
  "mordorDataset"
 ],
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "Task": 1,
 "EventReceivedTime": "2020-05-01 22:56:05",
 "ThreadID": 4588,
 "CommandLine": "\\\\?\\C:\\windows\\system32\\conhost.exe --headless --width 80 --height 25 --signal 0x54c --server 0x540",
 "CurrentDirectory": "C:\\ProgramData\\victim\\",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346545,
 "LogonGuid": "{47ab858c-dabe-5eac-f331-370000000000}",
 "ParentProcessId": "8524",
 "Version": 5,
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "ParentImage": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "Image": "C:\\Windows\\System32\\conhost.exe",
 "Company": "Microsoft Corporation",
 "ProcessId": "5156",
 "User": "DMEVALS\\pbeesly",
 "OriginalFileName": "CONHOST.EXE",
 "Hashes": "SHA1=11996F32DD85863A8C3BFF6D520F788A9211C8F7,MD5=C5E9B1D1103EDCEA2E408E9497A5A88F,SHA256=BAF97B2A629723947539CFF84E896CD29565AB4BB68B0CEC515EB5C5D6637B69,IMPHASH=F8DD0EF565DE87D97ABF9C62EA63EC21",
 "EventTime": "2020-05-01 22:56:04"
}
```
Normalized:
```json
{
 "event_id": "14eb4935-e5c3-5b2f-805a-8ba1eacdc373",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "7f9d8fc4897a4e3f747fdbaf07d08399cb72ccf90cacffc04625c8ce0823088e",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:56:04.494",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:56:04.494Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Launch",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x3731f3",
 "process.uid": "{47ab858c-e144-5eac-aa03-000000000400}",
 "process.pid": 5156,
 "process.path": "C:\\Windows\\System32\\conhost.exe",
 "process.command_line": "\\\\?\\C:\\windows\\system32\\conhost.exe --headless --width 80 --height 25 --signal 0x54c --server 0x540",
 "process.parent_uid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "process.parent_pid": 8524,
 "process.parent_path": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "file.hashes": {
  "sha1": "11996f32dd85863a8c3bff6d520f788a9211c8f7",
  "md5": "c5e9b1d1103edcea2e408e9497a5a88f",
  "sha256": "baf97b2a629723947539cff84e896cd29565ab4bb68b0cec515eb5c5d6637b69",
  "imphash": "f8dd0ef565de87d97abf9c62ea63ec21"
 }
}
```

## sysmon 13: Process Activity / Open

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:23",
 "port": 60737,
 "SourceThreadId": "504",
 "EventID": 10,
 "TargetProcessId": "2092",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceImage": "C:\\windows\\system32\\svchost.exe",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "TargetImage": "C:\\windows\\System32\\svchost.exe",
 "host": "wec.internal.cloudapp.net",
 "Task": 10,
 "ThreadID": 4396,
 "EventReceivedTime": "2020-05-01 22:55:26",
 "CallTrace": "C:\\windows\\SYSTEM32\\ntdll.dll+9c584|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+222a3|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+1a172|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+19e3b|C:\\windows\\SYSTEM32\\psmserviceexthost.dll+19318|C:\\windows\\SYSTEM32\\ntdll.dll+3089d|C:\\windows\\SYSTEM32\\ntdll.dll+34634|C:\\windows\\System32\\KERNEL32.DLL+17bd4|C:\\windows\\SYSTEM32\\ntdll.dll+6ced1",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:55:23.551",
 "Keywords": -9223372036854775808,
 "RecordNumber": 138295,
 "SourceProcessId": "900",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:26.493Z",
 "SeverityValue": 2,
 "Version": 3,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "GrantedAccess": "0x1000",
 "SourceProcessGUID": "{6bbf237a-cafb-5eac-1000-000000000400}",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "TargetProcessGUID": "{6bbf237a-cb97-5eac-6202-000000000400}",
 "ProcessId": "900",
 "Hostname": "UTICA.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3496,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "010d01a2-acbb-5410-abf2-17aa63c9c9e0",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "30c9711c26c4709793d3b614eb0d7953ea94f980cc9e1e4be1ae74d1be4a5ea1",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:23.551",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:23.551Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Open",
 "sensor_id": "sysmon",
 "host": "UTICA.dmevals.local",
 "process.uid": "{6bbf237a-cafb-5eac-1000-000000000400}",
 "process.pid": 900,
 "process.path": "C:\\windows\\system32\\svchost.exe",
 "target.process.uid": "{6bbf237a-cb97-5eac-6202-000000000400}",
 "target.process.pid": 2092,
 "target.process.path": "C:\\windows\\System32\\svchost.exe",
 "access_mask": "0x1000"
}
```

## sysmon 14: File System Activity / Create

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:30",
 "port": 60737,
 "TargetFilename": "C:\\Windows\\ServiceState\\EventLog\\Data\\lastalive1.dat",
 "EventID": 11,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 11,
 "ThreadID": 4588,
 "EventReceivedTime": "2020-05-01 22:55:32",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:55:30.544",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346394,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:32.558Z",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-cadd-5eac-2700-000000000400}",
 "CreationUtcTime": "2020-05-02 01:21:29.933",
 "Image": "C:\\windows\\System32\\svchost.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "1720",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "a23cf3af-9907-5a0a-9905-68351e8eef1b",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "438817269d5fa6922406a413324d9f60432009f46d223c7534bd769bbfd7b892",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:30.544",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:30.544Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "File System Activity",
 "class_uid": 1001,
 "activity": "Create",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-cadd-5eac-2700-000000000400}",
 "process.pid": 1720,
 "process.path": "C:\\windows\\System32\\svchost.exe",
 "file.path": "C:\\Windows\\ServiceState\\EventLog\\Data\\lastalive1.dat",
 "file.created": "2020-05-02T01:21:29.933Z"
}
```

## sysmon 15: Registry Value Activity / Set

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:30",
 "port": 60737,
 "SourceModuleName": "eventlog",
 "EventID": 13,
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 13,
 "ThreadID": 4588,
 "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\Config\\LastKnownGoodTime",
 "EventReceivedTime": "2020-05-01 22:55:32",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:55:30.839",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346395,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:32.558Z",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-cae1-5eac-4b00-000000000400}",
 "Details": "QWORD (0x01d6202d-0x244919ca)",
 "Image": "C:\\windows\\system32\\svchost.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "3292",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "1444f046-9f27-523a-baa3-00563f2023db",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "2d11e2487246ee8c4e6f01bccd3d7d724cbe33896e501992e87491f02e3c28c7",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:30.839",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:30.839Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Registry Value Activity",
 "class_uid": 201002,
 "activity": "Set",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-cae1-5eac-4b00-000000000400}",
 "process.pid": 3292,
 "process.path": "C:\\windows\\system32\\svchost.exe",
 "registry.key": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\Config\\LastKnownGoodTime",
 "registry.value": "QWORD (0x01d6202d-0x244919ca)"
}
```

## sysmon 16: File System Activity / Set Attributes

Raw:
```json
{
 "EventTime": "2020-05-01 22:59:16",
 "port": 60737,
 "TargetFilename": "C:\\Users\\pbeesly\\AppData\\Local\\Packages\\Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy\\LocalState\\ContentManagementSDK\\Creatives\\88000045\\1588388356.~tmp",
 "EventID": 2,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 2,
 "ThreadID": 4588,
 "EventReceivedTime": "2020-05-01 22:59:18",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:59:16.911",
 "Keywords": -9223372036854775808,
 "RecordNumber": 351288,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:59:18.975Z",
 "SeverityValue": 2,
 "Version": 4,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e203-5eac-bd03-000000000400}",
 "CreationUtcTime": "2020-05-02 02:59:16.896",
 "Image": "C:\\windows\\system32\\backgroundTaskHost.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "2180",
 "PreviousCreationUtcTime": "2020-05-02 02:59:16.896",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "df2cbfc1-f440-54d7-8c1d-8b7913d1c6f7",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "612ce4d0ccce34818ee83dd9f980b0bca62ca137e0a256653e5867a1e19cee21",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:59:16.911",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:59:16.911Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "File System Activity",
 "class_uid": 1001,
 "activity": "Set Attributes",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e203-5eac-bd03-000000000400}",
 "process.pid": 2180,
 "process.path": "C:\\windows\\system32\\backgroundTaskHost.exe",
 "file.path": "C:\\Users\\pbeesly\\AppData\\Local\\Packages\\Microsoft.Windows.ContentDeliveryManager_cw5n1h2txyewy\\LocalState\\ContentManagementSDK\\Creatives\\88000045\\1588388356.~tmp",
 "file.created": "2020-05-02T02:59:16.896Z",
 "file.previous_created": "2020-05-02T02:59:16.896Z"
}
```

## sysmon 17: DNS Activity / Query

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:02",
 "port": 60737,
 "SourceModuleName": "eventlog",
 "EventID": 22,
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "QueryName": "5.4.b.4.d.3.3.b.d.9.2.d.e.7.5.e.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.",
 "host": "wec.internal.cloudapp.net",
 "Task": 22,
 "ThreadID": 4600,
 "EventReceivedTime": "2020-05-01 22:56:05",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:56:00.765",
 "QueryResults": "type:  12 SCRANTON.dmevals.local;",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346535,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:05.812Z",
 "SeverityValue": 2,
 "Version": 5,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "QueryStatus": "0",
 "Image": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "8524",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "d770eef0-7cd2-58d2-97e3-4c09fbd4407e",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "69a368795b58c000f0595db9d2b52ec8aa117e36600efebae30177c281cdd071",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:56:00.765",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:56:00.765Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "DNS Activity",
 "class_uid": 4003,
 "activity": "Query",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e13c-5eac-a903-000000000400}",
 "process.pid": 8524,
 "process.path": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "dns.query": "5.4.b.4.d.3.3.b.d.9.2.d.e.7.5.e.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.",
 "dns.answers_text": "type:  12 SCRANTON.dmevals.local;",
 "dns.status": "0"
}
```

## sysmon 18: File System Activity / Delete

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:15",
 "port": 60737,
 "TargetFilename": "C:\\Users\\pbeesly\\AppData\\Local\\Temp\\__PSScriptPolicyTest_uwalamv2.sts.psm1",
 "EventID": 23,
 "Hashes": "SHA1=6AB83620379FC69F80C0242105DDFFD7D98D5D9D,MD5=D17FE0A3F47BE24A6453E9EF58C94641,SHA256=96AD1146EB96877EAB5942AE0736B82D8B5E2039A80D3D6932665C1A4C87DCF7,IMPHASH=00000000000000000000000000000000",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 23,
 "ThreadID": 4588,
 "EventReceivedTime": "2020-05-01 22:56:16",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:56:15.000",
 "Keywords": -9223372036854775808,
 "RecordNumber": 346840,
 "Archived": "true",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:17.014Z",
 "SeverityValue": 2,
 "Version": 5,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e14e-5eac-ac03-000000000400}",
 "IsExecutable": "false",
 "Image": "C:\\windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "5944",
 "User": "DMEVALS\\pbeesly",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "13a4ef8c-376a-550c-821b-4b934ae80e56",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "cb22cc946a8308ef9bef025930fda99e193c42d14db6ce40d60ccd5f57134dc1",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:56:15.000",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:56:15.000Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "File System Activity",
 "class_uid": 1001,
 "activity": "Delete",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e14e-5eac-ac03-000000000400}",
 "process.pid": 5944,
 "process.path": "C:\\windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "user": "DMEVALS\\pbeesly",
 "file.path": "C:\\Users\\pbeesly\\AppData\\Local\\Temp\\__PSScriptPolicyTest_uwalamv2.sts.psm1",
 "file.hashes": {
  "sha1": "6ab83620379fc69f80c0242105ddffd7d98d5d9d",
  "md5": "d17fe0a3f47be24a6453e9ef58c94641",
  "sha256": "96ad1146eb96877eab5942ae0736b82d8b5e2039a80d3d6932665c1a4c87dcf7",
  "imphash": "00000000000000000000000000000000"
 }
}
```

## sysmon 19: Network Activity / Open

Raw:
```json
{
 "DestinationIsIpv6": "true",
 "SourceModuleName": "eventlog",
 "@version": "1",
 "DestinationHostname": "-",
 "DestinationIp": "0:0:0:0:0:0:0:1",
 "host": "wec.internal.cloudapp.net",
 "DestinationPortName": "-",
 "DestinationPort": "389",
 "Domain": "NT AUTHORITY",
 "SourceIsIpv6": "true",
 "UtcTime": "2020-05-02 02:55:54.907",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:57.723Z",
 "SeverityValue": 2,
 "Initiated": "true",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{32aa854b-c662-5eac-4b00-000000000300}",
 "Protocol": "tcp",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "Hostname": "NEWYORK.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3968,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
 "port": 60737,
 "EventID": 3,
 "tags": [
  "mordorDataset"
 ],
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "Task": 3,
 "EventReceivedTime": "2020-05-01 22:55:57",
 "ThreadID": 4232,
 "SourceIp": "0:0:0:0:0:0:0:1",
 "SourcePortName": "-",
 "Keywords": -9223372036854775808,
 "RecordNumber": 250924,
 "Version": 5,
 "SourcePort": "57088",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "SourceHostname": "-",
 "Image": "C:\\Windows\\ADWS\\Microsoft.ActiveDirectory.WebServices.exe",
 "ProcessId": "3624",
 "User": "NT AUTHORITY\\SYSTEM",
 "EventTime": "2020-05-01 22:55:55"
}
```
Normalized:
```json
{
 "event_id": "5a2deaac-35e8-59be-9a4e-a8ddc529e5eb",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "a1c2c458cfc9bc8b09a416e2ab5a08b3bac879638031b4aeb48ede8829fa438e",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:55:54.907",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:55:54.907Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Open",
 "sensor_id": "sysmon",
 "host": "NEWYORK.dmevals.local",
 "user": "NT AUTHORITY\\SYSTEM",
 "process.uid": "{32aa854b-c662-5eac-4b00-000000000300}",
 "process.pid": 3624,
 "process.path": "C:\\Windows\\ADWS\\Microsoft.ActiveDirectory.WebServices.exe",
 "src.ip": "0:0:0:0:0:0:0:1",
 "src.port": 57088,
 "dst.ip": "0:0:0:0:0:0:0:1",
 "dst.port": 389,
 "network.protocol": "tcp",
 "network.initiated": "true"
}
```

## sysmon 20: Process Activity / Terminate

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:25",
 "port": 60737,
 "SourceModuleName": "eventlog",
 "EventID": 5,
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Sysmon",
 "AccountType": "User",
 "host": "wec.internal.cloudapp.net",
 "Task": 5,
 "ThreadID": 4588,
 "EventReceivedTime": "2020-05-01 22:56:26",
 "Domain": "NT AUTHORITY",
 "UtcTime": "2020-05-02 02:56:25.218",
 "Keywords": -9223372036854775808,
 "RecordNumber": 347776,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:26.473Z",
 "SeverityValue": 2,
 "Version": 3,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Microsoft-Windows-Sysmon/Operational",
 "AccountName": "SYSTEM",
 "ProcessGuid": "{47ab858c-e14e-5eac-ac03-000000000400}",
 "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "EventType": "INFO",
 "UserID": "S-1-5-18",
 "ProcessId": "5944",
 "Hostname": "SCRANTON.dmevals.local",
 "RuleName": "-",
 "ExecutionProcessID": 3484,
 "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
}
```
Normalized:
```json
{
 "event_id": "9b9234be-4a57-5143-9c41-227c9df4e3dd",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "5fe46e46324240985998023f2b3d6cea3de17db4259974075d3bf60de1bb214b",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-02 02:56:25.218",
 "time_field": "UtcTime",
 "time_utc_uncorrected": "2020-05-02T02:56:25.218Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Terminate",
 "sensor_id": "sysmon",
 "host": "SCRANTON.dmevals.local",
 "process.uid": "{47ab858c-e14e-5eac-ac03-000000000400}",
 "process.pid": 5944,
 "process.path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
}
```

## windows_security 1: Authentication / Logon

Raw:
```json
{
 "SourceModuleName": "eventlog",
 "@version": "1",
 "host": "wec.internal.cloudapp.net",
 "RestrictedAdminMode": "-",
 "VirtualAccount": "%%1843",
 "TargetDomainName": "DMEVALS.LOCAL",
 "ProcessName": "-",
 "SourceModuleType": "im_msvistalog",
 "TargetUserName": "NEWYORK$",
 "ElevatedToken": "%%1842",
 "@timestamp": "2020-05-02T02:55:56.721Z",
 "SeverityValue": 2,
 "SubjectUserName": "-",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "LmPackageName": "-",
 "EventType": "AUDIT_SUCCESS",
 "TransmittedServices": "-",
 "ImpersonationLevel": "%%1833",
 "TargetLinkedLogonId": "0x0",
 "Hostname": "NEWYORK.dmevals.local",
 "WorkstationName": "-",
 "Opcode": "Info",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
 "port": 60737,
 "TargetLogonId": "0x58f45b",
 "EventID": 4624,
 "tags": [
  "mordorDataset"
 ],
 "TargetOutboundUserName": "-",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x0",
 "LogonProcessName": "Kerberos",
 "Task": 12544,
 "IpAddress": "::1",
 "ThreadID": 2652,
 "EventReceivedTime": "2020-05-01 22:55:56",
 "TargetUserSid": "S-1-5-18",
 "Category": "Logon",
 "AuthenticationPackageName": "Kerberos",
 "LogonGuid": "{2ae0a698-7c53-02af-08c2-81dfeb66f781}",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146497,
 "KeyLength": "0",
 "Version": 2,
 "SubjectUserSid": "S-1-0-0",
 "Channel": "Security",
 "SubjectDomainName": "-",
 "TargetOutboundDomainName": "-",
 "ProcessId": "0x0",
 "LogonType": "3",
 "IpPort": "57088",
 "EventTime": "2020-05-01 22:55:54"
}
```
Normalized:
```json
{
 "event_id": "ae250b87-1825-594c-b5e6-ea98c33e22a2",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "d686dc66649ed893748d028e3fb0a30159ab4c085ce6a15927ff244181c0a35a",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:55:54",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:55:54.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logon",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS.LOCAL\\NEWYORK$",
 "session_id": "0x58f45b",
 "logon.type": 3,
 "src.ip": "::1",
 "src.port": 57088,
 "logon.auth_package": "Kerberos"
}
```

## windows_security 2: Authentication / Logoff

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:54",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4634,
 "TargetLogonId": "0x58f45b",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "host": "wec.internal.cloudapp.net",
 "Task": 12545,
 "ThreadID": 3188,
 "EventReceivedTime": "2020-05-01 22:55:56",
 "TargetDomainName": "DMEVALS",
 "TargetUserSid": "S-1-5-18",
 "Category": "Logoff",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146499,
 "SourceModuleType": "im_msvistalog",
 "TargetUserName": "NEWYORK$",
 "@timestamp": "2020-05-02T02:55:56.723Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Security",
 "EventType": "AUDIT_SUCCESS",
 "LogonType": "3",
 "Hostname": "NEWYORK.dmevals.local",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "81da9a4d-0e17-5982-a14f-7f4f01ddd8e4",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "0912d4ab155892059003d48f11f4f16769f6270b113ff777acaf6a199c7976a9",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:55:54",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:55:54.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logoff",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS\\NEWYORK$",
 "session_id": "0x58f45b",
 "logon.type": 3
}
```

## windows_security 3: Authentication / Logon

Raw:
```json
{
 "EventTime": "2020-05-01 23:11:18",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4648,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x372e81",
 "IpAddress": "10.0.1.6",
 "host": "wec.internal.cloudapp.net",
 "Task": 12544,
 "ThreadID": 6748,
 "EventReceivedTime": "2020-05-01 23:11:20",
 "TargetDomainName": "DMEVALS.LOCAL",
 "ActivityID": "{BCCD0404-4290-0000-39F8-EFD61F20D601}",
 "Category": "Logon",
 "TargetLogonGuid": "{11abf679-1e71-f613-727b-7ff764a02240}",
 "LogonGuid": "{5d20411e-b387-09de-5b31-308bbfcb313c}",
 "Keywords": -9214364837600034816,
 "RecordNumber": 81774,
 "TargetInfo": "cifs/NASHUA",
 "TargetUserName": "pbeesly",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T03:11:20.084Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x4",
 "TargetServerName": "NASHUA",
 "IpPort": "445",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 736,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "24c730ab-f5ed-5588-9194-2118e66aff48",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "52b40ffbbfdd81f34c0789608f453c6704ea7a0d02e6b30e443b6b6becfc0ffe",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 23:11:18",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T03:11:18.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logon",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x372e81",
 "target.user": "DMEVALS.LOCAL\\pbeesly",
 "target.host": "NASHUA",
 "target.service": "cifs/NASHUA",
 "src.ip": "10.0.1.6",
 "src.port": 445
}
```

## windows_security 4: Authorize Session / Assign Privileges

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:54",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4672,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x58f45b",
 "host": "wec.internal.cloudapp.net",
 "Task": 12548,
 "ThreadID": 2652,
 "EventReceivedTime": "2020-05-01 22:55:55",
 "Category": "Special Logon",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146496,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:55.721Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-18",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "NEWYORK$",
 "PrivilegeList": "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\r\n\t\t\tSeEnableDelegationPrivilege",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "Hostname": "NEWYORK.dmevals.local",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "0aa05885-19c5-5e63-95ac-9332a97fe05b",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "a2f2106d6af5262dab982614b8072af75311dce28af576895ac831fb1465b5bf",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:55:54",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:55:54.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authorize Session",
 "class_uid": 3003,
 "activity": "Assign Privileges",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS\\NEWYORK$",
 "session_id": "0x58f45b",
 "privileges": "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\r\n\t\t\tSeEnableDelegationPrivilege"
}
```

## windows_security 5: Process Activity / Launch

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:56",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4688,
 "TargetLogonId": "0x0",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x3731f3",
 "host": "wec.internal.cloudapp.net",
 "Task": 13312,
 "ThreadID": 5744,
 "NewProcessName": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "EventReceivedTime": "2020-05-01 22:55:57",
 "TargetDomainName": "-",
 "MandatoryLabel": "S-1-16-8192",
 "TargetUserSid": "S-1-0-0",
 "ParentProcessName": "C:\\Windows\\explorer.exe",
 "CommandLine": "\"C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr\" /S",
 "Category": "Process Creation",
 "Keywords": -9214364837600034816,
 "RecordNumber": 70089,
 "SourceModuleType": "im_msvistalog",
 "TokenElevationType": "%%1938",
 "TargetUserName": "-",
 "@timestamp": "2020-05-02T02:55:57.748Z",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "NewProcessId": "0x214c",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x1158",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 4,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "5d23bc86-3e86-5bef-aa81-92d39e1b0d21",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "9e618b589158ed6a164fcad473cb2e6557ed703e0f87c737828e2a83d8bfcf82",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:55:56",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:55:56.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Launch",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x3731f3",
 "process.pid": 8524,
 "process.path": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "process.command_line": "\"C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr\" /S",
 "process.parent_pid": 4440,
 "process.parent_path": "C:\\Windows\\explorer.exe"
}
```

## windows_security 6: Process Activity / Terminate

Raw:
```json
{
 "EventTime": "2020-05-01 22:55:28",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4689,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x3e7",
 "host": "wec.internal.cloudapp.net",
 "Task": 13313,
 "ThreadID": 5744,
 "EventReceivedTime": "2020-05-01 22:55:30",
 "ProcessName": "C:\\Windows\\System32\\svchost.exe",
 "Category": "Process Termination",
 "Keywords": -9214364837600034816,
 "RecordNumber": 70084,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:55:30.545Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-18",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "SCRANTON$",
 "SubjectDomainName": "DMEVALS",
 "Status": "0x0",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x23f4",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 4,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "4424f20a-6873-5478-b1eb-7ee767558d17",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "a9683ac32fb2a8e8aee62b0bbc4641c6d43ea3a854ed0a670249148e8a72d886",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:55:28",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:55:28.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Terminate",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\SCRANTON$",
 "session_id": "0x3e7",
 "process.pid": 9204,
 "process.path": "C:\\Windows\\System32\\svchost.exe"
}
```

## windows_security 7: Windows Service Activity / Create

Raw:
```json
{
 "EventTime": "2020-05-01 23:04:15",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4697,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "ServiceFileName": "C:\\Windows\\System32\\javamtsup.exe",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x372e81",
 "ServiceAccount": "LocalSystem",
 "host": "wec.internal.cloudapp.net",
 "Task": 12289,
 "ThreadID": 6748,
 "EventReceivedTime": "2020-05-01 23:04:16",
 "ServiceName": "javamtsup",
 "ActivityID": "{BCCD0404-4290-0000-39F8-EFD61F20D601}",
 "Category": "Security System Extension",
 "Keywords": -9214364837600034816,
 "RecordNumber": 73622,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T03:04:16.783Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "SubjectDomainName": "DMEVALS",
 "ServiceStartType": "2",
 "EventType": "AUDIT_SUCCESS",
 "Hostname": "SCRANTON.dmevals.local",
 "ServiceType": "0x10",
 "ExecutionProcessID": 736,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "8c6a6cb6-480f-5d6b-a47f-ddd35cae00c5",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "4bb17ea03165dc6d0d2f323b3bed94af5a5fafbc9f5be209a9907635e2df1ea0",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 23:04:15",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T03:04:15.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Windows Service Activity",
 "class_uid": 201004,
 "activity": "Create",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x372e81",
 "service.name": "javamtsup",
 "service.account": "LocalSystem",
 "service.start_type": "2",
 "file.path": "C:\\Windows\\System32\\javamtsup.exe"
}
```

## windows_security 8: Authentication / Logon

Raw:
```json
{
 "SourceModuleName": "eventlog",
 "@version": "1",
 "host": "wec.internal.cloudapp.net",
 "RestrictedAdminMode": "-",
 "VirtualAccount": "%%1843",
 "TargetDomainName": "DMEVALS.LOCAL",
 "ProcessName": "-",
 "SourceModuleType": "im_msvistalog",
 "TargetUserName": "NEWYORK$",
 "ElevatedToken": "%%1842",
 "@timestamp": "2020-05-02T02:56:48.674Z",
 "SeverityValue": 2,
 "SubjectUserName": "-",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "LmPackageName": "-",
 "EventType": "AUDIT_SUCCESS",
 "TransmittedServices": "-",
 "ImpersonationLevel": "%%1833",
 "TargetLinkedLogonId": "0x0",
 "Hostname": "NEWYORK.dmevals.local",
 "WorkstationName": "-",
 "Opcode": "Info",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
 "port": 60737,
 "TargetLogonId": "0x590f95",
 "EventID": 4624,
 "tags": [
  "mordorDataset"
 ],
 "TargetOutboundUserName": "-",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x0",
 "LogonProcessName": "Kerberos",
 "Task": 12544,
 "IpAddress": "fe80::e40c:95b6:b0a7:6429",
 "ThreadID": 3504,
 "EventReceivedTime": "2020-05-01 22:56:48",
 "TargetUserSid": "S-1-5-18",
 "Category": "Logon",
 "AuthenticationPackageName": "Kerberos",
 "LogonGuid": "{8e9952b9-76c2-4180-9723-806b9f40f806}",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146522,
 "KeyLength": "0",
 "Version": 2,
 "SubjectUserSid": "S-1-0-0",
 "Channel": "Security",
 "SubjectDomainName": "-",
 "TargetOutboundDomainName": "-",
 "ProcessId": "0x0",
 "LogonType": "3",
 "IpPort": "57090",
 "EventTime": "2020-05-01 22:56:47"
}
```
Normalized:
```json
{
 "event_id": "4755372c-0b96-5f35-852d-ddb64458bffd",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "0681fe8450a442e8fb822300f02a757f8c6bb6247dd1307aad6bd35140679808",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:47",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:47.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logon",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS.LOCAL\\NEWYORK$",
 "session_id": "0x590f95",
 "logon.type": 3,
 "src.ip": "fe80::e40c:95b6:b0a7:6429",
 "src.port": 57090,
 "logon.auth_package": "Kerberos"
}
```

## windows_security 9: Authentication / Logoff

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:47",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4634,
 "TargetLogonId": "0x591102",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "host": "wec.internal.cloudapp.net",
 "Task": 12545,
 "ThreadID": 3188,
 "EventReceivedTime": "2020-05-01 22:56:48",
 "TargetDomainName": "DMEVALS",
 "TargetUserSid": "S-1-5-18",
 "Category": "Logoff",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146558,
 "SourceModuleType": "im_msvistalog",
 "TargetUserName": "NEWYORK$",
 "@timestamp": "2020-05-02T02:56:48.681Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Security",
 "EventType": "AUDIT_SUCCESS",
 "LogonType": "3",
 "Hostname": "NEWYORK.dmevals.local",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "1a424623-e74d-5ae1-9449-478bf96c05f8",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "ede11deaddff1085b75d62fb963e4e2cdbd8abcbb278388a0ae1769d3f89fac0",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:47",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:47.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logoff",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS\\NEWYORK$",
 "session_id": "0x591102",
 "logon.type": 3
}
```

## windows_security 10: Authentication / Logon

Raw:
```json
{
 "EventTime": "2020-05-01 23:11:40",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4648,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x3e7",
 "IpAddress": "-",
 "host": "wec.internal.cloudapp.net",
 "Task": 12544,
 "ThreadID": 800,
 "EventReceivedTime": "2020-05-01 23:11:41",
 "TargetDomainName": "DMEVALS",
 "ProcessName": "C:\\Windows\\PSEXESVC.exe",
 "ActivityID": "{55C748F1-AE9F-0001-EE1C-BFD51F20D601}",
 "Category": "Logon",
 "TargetLogonGuid": "{db04e9ea-00ce-fea4-6cff-418aec602632}",
 "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
 "Keywords": -9214364837600034816,
 "RecordNumber": 65437,
 "TargetInfo": "localhost",
 "TargetUserName": "pbeesly",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T03:11:41.262Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-18",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "NASHUA$",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x23f4",
 "TargetServerName": "localhost",
 "IpPort": "-",
 "Hostname": "NASHUA.dmevals.local",
 "ExecutionProcessID": 728,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "53225cd7-fc0f-57c7-8b86-8afa2a3605a4",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "64a39589b9840410812656a1f2b391c33895fa4bbd9881ca479ff4f47eed5c94",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 23:11:40",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T03:11:40.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logon",
 "sensor_id": "windows_security",
 "host": "NASHUA.dmevals.local",
 "user": "DMEVALS\\NASHUA$",
 "session_id": "0x3e7",
 "target.user": "DMEVALS\\pbeesly",
 "target.host": "localhost",
 "target.service": "localhost",
 "src.ip": null,
 "src.port": null
}
```

## windows_security 11: Authorize Session / Assign Privileges

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:47",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4672,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x590f95",
 "host": "wec.internal.cloudapp.net",
 "Task": 12548,
 "ThreadID": 3504,
 "EventReceivedTime": "2020-05-01 22:56:48",
 "Category": "Special Logon",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146521,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:48.673Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-18",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "NEWYORK$",
 "PrivilegeList": "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\r\n\t\t\tSeEnableDelegationPrivilege",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "Hostname": "NEWYORK.dmevals.local",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "8962c79d-4139-532c-b106-8e7fa914ec25",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "51847c086d22486145dcddad0c1023b270d618c3a65cd07fadbe8965109d2e83",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:47",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:47.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authorize Session",
 "class_uid": 3003,
 "activity": "Assign Privileges",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS\\NEWYORK$",
 "session_id": "0x590f95",
 "privileges": "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\r\n\t\t\tSeEnableDelegationPrivilege"
}
```

## windows_security 12: Process Activity / Launch

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:04",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4688,
 "TargetLogonId": "0x0",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x3731f3",
 "host": "wec.internal.cloudapp.net",
 "Task": 13312,
 "ThreadID": 4796,
 "NewProcessName": "C:\\Windows\\System32\\conhost.exe",
 "EventReceivedTime": "2020-05-01 22:56:05",
 "TargetDomainName": "-",
 "MandatoryLabel": "S-1-16-8192",
 "TargetUserSid": "S-1-0-0",
 "ParentProcessName": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "CommandLine": "\\\\?\\C:\\windows\\system32\\conhost.exe --headless --width 80 --height 25 --signal 0x54c --server 0x540",
 "Category": "Process Creation",
 "Keywords": -9214364837600034816,
 "RecordNumber": 70102,
 "SourceModuleType": "im_msvistalog",
 "TokenElevationType": "%%1938",
 "TargetUserName": "-",
 "@timestamp": "2020-05-02T02:56:05.819Z",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "NewProcessId": "0x1424",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x214c",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 4,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "532b7d95-ac04-517f-8b7a-dad9959668f3",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "942d59fbdc750e9e27e12943c32d411d10e176d5f5dc1cc778aedd899be725b8",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:04",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:04.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Launch",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x3731f3",
 "process.pid": 5156,
 "process.path": "C:\\Windows\\System32\\conhost.exe",
 "process.command_line": "\\\\?\\C:\\windows\\system32\\conhost.exe --headless --width 80 --height 25 --signal 0x54c --server 0x540",
 "process.parent_pid": 8524,
 "process.parent_path": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr"
}
```

## windows_security 13: Process Activity / Terminate

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:25",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4689,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x3731f3",
 "host": "wec.internal.cloudapp.net",
 "Task": 13313,
 "ThreadID": 4520,
 "EventReceivedTime": "2020-05-01 22:56:27",
 "ProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
 "Category": "Process Termination",
 "Keywords": -9214364837600034816,
 "RecordNumber": 70413,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:27.468Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "SubjectDomainName": "DMEVALS",
 "Status": "0x0",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x1738",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 4,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "deaa6f46-7142-5587-9775-a775ecbd0698",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "3588c1206d1e59bbdf732e56801a2c72949f04c86b47f40a93518bd2c5aec0da",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:25",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:25.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Terminate",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x3731f3",
 "process.pid": 5944,
 "process.path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
}
```

## windows_security 14: Windows Service Activity / Create

Raw:
```json
{
 "EventTime": "2020-05-01 23:11:39",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4697,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "ServiceFileName": "%SystemRoot%\\PSEXESVC.exe",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x866b2c",
 "ServiceAccount": "LocalSystem",
 "host": "wec.internal.cloudapp.net",
 "Task": 12289,
 "ThreadID": 4472,
 "EventReceivedTime": "2020-05-01 23:11:41",
 "ServiceName": "PSEXESVC",
 "ActivityID": "{55C748F1-AE9F-0001-EE1C-BFD51F20D601}",
 "Category": "Security System Extension",
 "Keywords": -9214364837600034816,
 "RecordNumber": 65406,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T03:11:41.244Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "SubjectDomainName": "DMEVALS",
 "ServiceStartType": "3",
 "EventType": "AUDIT_SUCCESS",
 "Hostname": "NASHUA.dmevals.local",
 "ServiceType": "0x10",
 "ExecutionProcessID": 728,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "33e88484-5262-5ef6-8496-fc278b2d00fb",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "cf0a130266f7b9ce1d9f0b1deb511c83ed9b1b2eb530f5236c30a2b053cb381e",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 23:11:39",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T03:11:39.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Windows Service Activity",
 "class_uid": 201004,
 "activity": "Create",
 "sensor_id": "windows_security",
 "host": "NASHUA.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x866b2c",
 "service.name": "PSEXESVC",
 "service.account": "LocalSystem",
 "service.start_type": "3",
 "file.path": "%SystemRoot%\\PSEXESVC.exe"
}
```

## windows_security 15: Authentication / Logon

Raw:
```json
{
 "SourceModuleName": "eventlog",
 "@version": "1",
 "host": "wec.internal.cloudapp.net",
 "RestrictedAdminMode": "-",
 "VirtualAccount": "%%1843",
 "TargetDomainName": "DMEVALS.LOCAL",
 "ProcessName": "-",
 "SourceModuleType": "im_msvistalog",
 "TargetUserName": "NEWYORK$",
 "ElevatedToken": "%%1842",
 "@timestamp": "2020-05-02T02:56:48.674Z",
 "SeverityValue": 2,
 "SubjectUserName": "-",
 "OpcodeValue": 0,
 "Severity": "INFO",
 "LmPackageName": "-",
 "EventType": "AUDIT_SUCCESS",
 "TransmittedServices": "-",
 "ImpersonationLevel": "%%1833",
 "TargetLinkedLogonId": "0x0",
 "Hostname": "NEWYORK.dmevals.local",
 "WorkstationName": "-",
 "Opcode": "Info",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
 "port": 60737,
 "TargetLogonId": "0x5910b7",
 "EventID": 4624,
 "tags": [
  "mordorDataset"
 ],
 "TargetOutboundUserName": "-",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x0",
 "LogonProcessName": "Kerberos",
 "Task": 12544,
 "IpAddress": "::1",
 "ThreadID": 3188,
 "EventReceivedTime": "2020-05-01 22:56:48",
 "TargetUserSid": "S-1-5-18",
 "ActivityID": "{A725FCD6-CBDF-0000-6337-C31E1D20D601}",
 "Category": "Logon",
 "AuthenticationPackageName": "Kerberos",
 "LogonGuid": "{8e9952b9-76c2-4180-9723-806b9f40f806}",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146525,
 "KeyLength": "0",
 "Version": 2,
 "SubjectUserSid": "S-1-0-0",
 "Channel": "Security",
 "SubjectDomainName": "-",
 "TargetOutboundDomainName": "-",
 "ProcessId": "0x0",
 "LogonType": "3",
 "IpPort": "0",
 "EventTime": "2020-05-01 22:56:47"
}
```
Normalized:
```json
{
 "event_id": "76369e54-2615-511f-b1eb-cc8f5f49231e",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "9b276640caf564c5b82b907804421d25cb656a2e6e22472a432a017a4a4f9b0f",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:47",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:47.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logon",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS.LOCAL\\NEWYORK$",
 "session_id": "0x5910b7",
 "logon.type": 3,
 "src.ip": "::1",
 "src.port": 0,
 "logon.auth_package": "Kerberos"
}
```

## windows_security 16: Authentication / Logoff

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:47",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4634,
 "TargetLogonId": "0x5910b7",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "host": "wec.internal.cloudapp.net",
 "Task": 12545,
 "ThreadID": 3188,
 "EventReceivedTime": "2020-05-01 22:56:48",
 "TargetDomainName": "DMEVALS",
 "TargetUserSid": "S-1-5-18",
 "Category": "Logoff",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146559,
 "SourceModuleType": "im_msvistalog",
 "TargetUserName": "NEWYORK$",
 "@timestamp": "2020-05-02T02:56:48.681Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "Severity": "INFO",
 "Channel": "Security",
 "EventType": "AUDIT_SUCCESS",
 "LogonType": "3",
 "Hostname": "NEWYORK.dmevals.local",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "819942c5-7f2b-5165-8e02-2365e278be84",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "94e3d2e67069ebcf1c8690b6a34659f1efa96cd470a4f0792897b352f72b3c96",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:47",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:47.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logoff",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS\\NEWYORK$",
 "session_id": "0x5910b7",
 "logon.type": 3
}
```

## windows_security 17: Authentication / Logon

Raw:
```json
{
 "EventTime": "2020-05-01 23:12:25",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4648,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x372e81",
 "IpAddress": "10.0.1.6",
 "host": "wec.internal.cloudapp.net",
 "Task": 12544,
 "ThreadID": 2148,
 "EventReceivedTime": "2020-05-01 23:12:26",
 "TargetDomainName": "DMEVALS.LOCAL",
 "ActivityID": "{BCCD0404-4290-0000-39F8-EFD61F20D601}",
 "Category": "Logon",
 "TargetLogonGuid": "{6860e228-4ebb-69d9-88aa-8f1f6f5e14e5}",
 "LogonGuid": "{5d20411e-b387-09de-5b31-308bbfcb313c}",
 "Keywords": -9214364837600034816,
 "RecordNumber": 81823,
 "TargetInfo": "cifs/NASHUA",
 "TargetUserName": "pbeesly",
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T03:12:26.674Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x4",
 "TargetServerName": "NASHUA",
 "IpPort": "445",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 736,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "9401128b-1794-533d-a675-3f6105ebc960",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "b9c4945db2ba6d8da2d95af6a7d0bfcd122ed167336f9b23d7817599bd368fa8",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 23:12:25",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T03:12:25.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authentication",
 "class_uid": 3002,
 "activity": "Logon",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x372e81",
 "target.user": "DMEVALS.LOCAL\\pbeesly",
 "target.host": "NASHUA",
 "target.service": "cifs/NASHUA",
 "src.ip": "10.0.1.6",
 "src.port": 445
}
```

## windows_security 18: Authorize Session / Assign Privileges

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:47",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4672,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x5910b7",
 "host": "wec.internal.cloudapp.net",
 "Task": 12548,
 "ThreadID": 3188,
 "EventReceivedTime": "2020-05-01 22:56:48",
 "ActivityID": "{A725FCD6-CBDF-0000-6337-C31E1D20D601}",
 "Category": "Special Logon",
 "Keywords": -9214364837600034816,
 "RecordNumber": 146524,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:48.674Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-18",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "NEWYORK$",
 "PrivilegeList": "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\r\n\t\t\tSeEnableDelegationPrivilege",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "Hostname": "NEWYORK.dmevals.local",
 "ExecutionProcessID": 704,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "1484b386-6a14-5337-882a-4070e845a79f",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "bc0bcaeb29d08c6f25c42f549fcfe873ecb79359c7063f96bdf8f53d19b81b5d",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:47",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:47.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Authorize Session",
 "class_uid": 3003,
 "activity": "Assign Privileges",
 "sensor_id": "windows_security",
 "host": "NEWYORK.dmevals.local",
 "user": "DMEVALS\\NEWYORK$",
 "session_id": "0x5910b7",
 "privileges": "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\r\n\t\t\tSeEnableDelegationPrivilege"
}
```

## windows_security 19: Process Activity / Launch

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:04",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4688,
 "TargetLogonId": "0x0",
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x3731f3",
 "host": "wec.internal.cloudapp.net",
 "Task": 13312,
 "ThreadID": 4796,
 "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
 "EventReceivedTime": "2020-05-01 22:56:05",
 "TargetDomainName": "-",
 "MandatoryLabel": "S-1-16-8192",
 "TargetUserSid": "S-1-0-0",
 "ParentProcessName": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr",
 "CommandLine": "\"C:\\windows\\system32\\cmd.exe\"",
 "Category": "Process Creation",
 "Keywords": -9214364837600034816,
 "RecordNumber": 70109,
 "SourceModuleType": "im_msvistalog",
 "TokenElevationType": "%%1938",
 "TargetUserName": "-",
 "@timestamp": "2020-05-02T02:56:05.825Z",
 "SeverityValue": 2,
 "Version": 2,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "NewProcessId": "0xad4",
 "SubjectDomainName": "DMEVALS",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0x214c",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 4,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "28011d11-1ad0-5c95-ac99-2c3b3b877963",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "a7defb842bd404c25845b0692fffe622c3cdbdf5705bedeeea8ace41d85f7d17",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:04",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:04.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Launch",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x3731f3",
 "process.pid": 2772,
 "process.path": "C:\\Windows\\System32\\cmd.exe",
 "process.command_line": "\"C:\\windows\\system32\\cmd.exe\"",
 "process.parent_pid": 8524,
 "process.parent_path": "C:\\ProgramData\\victim\\\u00e2\u20ac\u00aecod.3aka3.scr"
}
```

## windows_security 20: Process Activity / Terminate

Raw:
```json
{
 "EventTime": "2020-05-01 22:56:26",
 "port": 60737,
 "Opcode": "Info",
 "EventID": 4689,
 "SourceModuleName": "eventlog",
 "tags": [
  "mordorDataset"
 ],
 "@version": "1",
 "SourceName": "Microsoft-Windows-Security-Auditing",
 "SubjectLogonId": "0x3731f3",
 "host": "wec.internal.cloudapp.net",
 "Task": 13313,
 "ThreadID": 4520,
 "EventReceivedTime": "2020-05-01 22:56:28",
 "ProcessName": "C:\\Windows\\System32\\cmd.exe",
 "Category": "Process Termination",
 "Keywords": -9214364837600034816,
 "RecordNumber": 70414,
 "SourceModuleType": "im_msvistalog",
 "@timestamp": "2020-05-02T02:56:28.475Z",
 "SeverityValue": 2,
 "Version": 0,
 "OpcodeValue": 0,
 "SubjectUserSid": "S-1-5-21-1830255721-3727074217-2423397540-1107",
 "Severity": "INFO",
 "Channel": "Security",
 "SubjectUserName": "pbeesly",
 "SubjectDomainName": "DMEVALS",
 "Status": "0x0",
 "EventType": "AUDIT_SUCCESS",
 "ProcessId": "0xad4",
 "Hostname": "SCRANTON.dmevals.local",
 "ExecutionProcessID": 4,
 "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"
}
```
Normalized:
```json
{
 "event_id": "a7b8680e-522d-5d8a-b4ac-dfd0c5981e50",
 "source_type": "winjson",
 "mapping_version": 5,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "2c5a46fcbe216901fdfedde0b593883f85b15782709b4398359a52fb424132f7",
 "time_corrected": null,
 "uncertainty_ms": null,
 "time_raw": "2020-05-01 22:56:26",
 "time_field": "EventTime",
 "time_utc_uncorrected": "2020-05-02T02:56:26.000Z",
 "zone_source": "declared",
 "precision_ms": 1000,
 "class_name": "Process Activity",
 "class_uid": 1007,
 "activity": "Terminate",
 "sensor_id": "windows_security",
 "host": "SCRANTON.dmevals.local",
 "user": "DMEVALS\\pbeesly",
 "session_id": "0x3731f3",
 "process.pid": 2772,
 "process.path": "C:\\Windows\\System32\\cmd.exe"
}
```

## zeek 1: Network Activity / Traffic

Raw:
```json
{
 "@stream": "conn",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205199.82437,
 "uid": "Cvf4XX17hSAgXDdGEd",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 54243,
 "id_resp_h": "10.0.0.4",
 "id_resp_p": 53,
 "proto": "udp",
 "service": "dns",
 "duration": 0.001528024673461914,
 "orig_bytes": 39,
 "resp_bytes": 55,
 "conn_state": "SF",
 "missed_bytes": 0,
 "history": "Dd",
 "orig_pkts": 1,
 "orig_ip_bytes": 67,
 "resp_pkts": 1,
 "resp_ip_bytes": 83,
 "orig_l2_addr": "00:0d:3a:13:e3:69",
 "resp_l2_addr": "12:34:56:78:9a:bc"
}
```
Normalized:
```json
{
 "event_id": "06cb252a-0b11-51bf-9c62-c32e6e637032",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "0d248daf1b01c85f9cb68f574d75b1ac95bd237a530b35d41c34cc20c918b7b0",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "conn",
 "stream_from": "@stream",
 "time_raw": "1588205199.82437",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:06:39.824Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "Cvf4XX17hSAgXDdGEd",
 "src.ip": "10.0.1.6",
 "src.port": 54243,
 "dst.ip": "10.0.0.4",
 "dst.port": 53,
 "network.protocol": "udp",
 "network.service": "dns",
 "network.duration_s": 0.001528024673461914
}
```

## zeek 2: DNS Activity / Query

Raw:
```json
{
 "@stream": "dns",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205199.82437,
 "uid": "Cvf4XX17hSAgXDdGEd",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 54243,
 "id_resp_h": "10.0.0.4",
 "id_resp_p": 53,
 "proto": "udp",
 "trans_id": 41180,
 "rtt": 0.001528024673461914,
 "query": "newyork.dmevals.local",
 "qclass": 1,
 "qclass_name": "C_INTERNET",
 "qtype": 1,
 "qtype_name": "A",
 "rcode": 0,
 "rcode_name": "NOERROR",
 "AA": true,
 "TC": false,
 "RD": true,
 "RA": true,
 "Z": 0,
 "answers": [
  "10.0.0.4"
 ],
 "TTLs": [
  3600.0
 ],
 "rejected": false
}
```
Normalized:
```json
{
 "event_id": "5464a45a-035d-5d9a-b35f-6dba6be1720e",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "8e362d65decbcc8d4d67bc8c51319b3e1dfe2a3db91e0989239e61d0994b4c32",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "dns",
 "stream_from": "@stream",
 "time_raw": "1588205199.82437",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:06:39.824Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "DNS Activity",
 "class_uid": 4003,
 "activity": "Query",
 "sensor_id": "zeek",
 "network.uid": "Cvf4XX17hSAgXDdGEd",
 "src.ip": "10.0.1.6",
 "src.port": 54243,
 "dst.ip": "10.0.0.4",
 "dst.port": 53,
 "network.protocol": "udp",
 "dns.query": "newyork.dmevals.local",
 "dns.query_type": "A",
 "dns.response_code": "NOERROR",
 "dns.answers": [
  "10.0.0.4"
 ]
}
```

## zeek 3: Network File Activity / Other

Raw:
```json
{
 "@stream": "files",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588206049.300416,
 "fuid": "FZ7E9x2gD5KHc8KoDg",
 "tx_hosts": [
  "10.0.0.4"
 ],
 "rx_hosts": [
  "10.0.1.6"
 ],
 "conn_uids": [
  "CF37FuG0Jho600cAa"
 ],
 "source": "SMB",
 "depth": 0,
 "analyzers": [
  "MD5",
  "SHA1"
 ],
 "mime_type": "text/ini",
 "filename": "dmevals.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini",
 "duration": 0.0,
 "is_orig": false,
 "seen_bytes": 22,
 "total_bytes": 22,
 "missing_bytes": 0,
 "overflow_bytes": 0,
 "timedout": false,
 "md5": "cc85d7649546d3c0b1607f761b73fec2",
 "sha1": "1a1a10b819f321b91b47d7dd73668406a15992db"
}
```
Normalized:
```json
{
 "event_id": "04a09b73-9b3e-56bb-9d77-051593e4cc1e",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "16b2db1433c163286d545d8ed1667b29020861e47ce36fcc3fb8ab4ff41cae44",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "files",
 "stream_from": "@stream",
 "time_raw": "1588206049.300416",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:20:49.300Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network File Activity",
 "class_uid": 4010,
 "activity": "Other",
 "sensor_id": "zeek",
 "file.id": "FZ7E9x2gD5KHc8KoDg",
 "network.uids": [
  "CF37FuG0Jho600cAa"
 ],
 "src.ips": [
  "10.0.0.4"
 ],
 "dst.ips": [
  "10.0.1.6"
 ],
 "network.service": "SMB",
 "file.name": "dmevals.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini",
 "file.mime_type": "text/ini",
 "file.size": 22,
 "file.from_originator": false,
 "file.hashes": {
  "md5": "cc85d7649546d3c0b1607f761b73fec2",
  "sha1": "1a1a10b819f321b91b47d7dd73668406a15992db"
 }
}
```

## zeek 4: HTTP Activity / Other

Raw:
```json
{
 "@stream": "http",
 "@system": "simplerockbuild.simplerock.lan",
 "@proc": "zeek",
 "ts": 1588206738.09551,
 "uid": "ChOJWf3yQbPwENbBK1",
 "id_orig_h": "10.0.1.4",
 "id_orig_p": 60757,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 80,
 "trans_depth": 1,
 "method": "OPTIONS",
 "host": "192.168.0.4",
 "uri": "/",
 "version": "1.1",
 "user_agent": "DavClnt",
 "request_body_len": 0,
 "response_body_len": 209,
 "status_code": 403,
 "status_msg": "Forbidden",
 "tags": [],
 "resp_fuids": [
  "F7rWMf1rWbywzkeiU"
 ],
 "resp_mime_types": [
  "text/html"
 ],
 "client_header_names": [
  "CONNECTION",
  "USER-AGENT",
  "TRANSLATE",
  "HOST"
 ]
}
```
Normalized:
```json
{
 "event_id": "efbedab1-c392-5cd0-8561-696a974fb191",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "f30932f0a9d41663a01b0baf659e06bd1f5beffb4b6a6818e08952c2e73c7292",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "http",
 "stream_from": "@stream",
 "time_raw": "1588206738.09551",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:32:18.095Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "HTTP Activity",
 "class_uid": 4002,
 "activity": "Other",
 "sensor_id": "zeek",
 "network.uid": "ChOJWf3yQbPwENbBK1",
 "src.ip": "10.0.1.4",
 "src.port": 60757,
 "dst.ip": "192.168.0.4",
 "dst.port": 80,
 "http.method": "OPTIONS",
 "http.host": "192.168.0.4",
 "http.uri": "/",
 "http.user_agent": "DavClnt",
 "http.status": 403,
 "file.ids": [
  "F7rWMf1rWbywzkeiU"
 ]
}
```

## zeek 5: Network Activity / Traffic

Raw:
```json
{
 "@stream": "ssl",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588207244.736422,
 "uid": "CpnezL3085IfcJzSAe",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 57091,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 8443,
 "version": "TLSv12",
 "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
 "curve": "secp256r1",
 "server_name": "192.168.0.4",
 "resumed": false,
 "established": true,
 "cert_chain_fuids": [
  "F1v6sJmRC73GU6WT3"
 ],
 "client_cert_chain_fuids": [],
 "subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "validation_status": "self signed certificate",
 "resp_certificate_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```
Normalized:
```json
{
 "event_id": "41650267-5bb6-59ef-877e-c1e297eec291",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "8f8ffcc6c27e49a29280a673f3084393730d20ee453e444dcb77548f3f19581d",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "ssl",
 "stream_from": "@stream",
 "time_raw": "1588207244.736422",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:40:44.736Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "CpnezL3085IfcJzSAe",
 "src.ip": "10.0.1.6",
 "src.port": 57091,
 "dst.ip": "192.168.0.4",
 "dst.port": 8443,
 "tls.server_name": "192.168.0.4",
 "tls.version": "TLSv12",
 "tls.subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.validation": "self signed certificate",
 "tls.cert_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "tls.ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "tls.ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```

## zeek 6: Network Activity / Traffic

Raw:
```json
{
 "@stream": "conn",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205199.827696,
 "uid": "CJ21Le4zsTUcyKKi98",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 56880,
 "id_resp_h": "10.0.0.4",
 "id_resp_p": 445,
 "proto": "tcp",
 "service": "gssapi,smb,krb",
 "duration": 10.761076927185059,
 "orig_bytes": 4020,
 "resp_bytes": 1681,
 "conn_state": "RSTO",
 "missed_bytes": 0,
 "history": "ShADdaR",
 "orig_pkts": 12,
 "orig_ip_bytes": 1307,
 "resp_pkts": 11,
 "resp_ip_bytes": 2133,
 "orig_l2_addr": "00:0d:3a:13:e3:69",
 "resp_l2_addr": "12:34:56:78:9a:bc"
}
```
Normalized:
```json
{
 "event_id": "5380d8c3-6b1a-5ac6-8bae-88827a932cf5",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "87147dab4dc5b67efb96d54c82283b1095444eb733539ba569f206d04f6bf400",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "conn",
 "stream_from": "@stream",
 "time_raw": "1588205199.827696",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:06:39.827Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "CJ21Le4zsTUcyKKi98",
 "src.ip": "10.0.1.6",
 "src.port": 56880,
 "dst.ip": "10.0.0.4",
 "dst.port": 445,
 "network.protocol": "tcp",
 "network.service": "gssapi,smb,krb",
 "network.duration_s": 10.761076927185059
}
```

## zeek 7: DNS Activity / Query

Raw:
```json
{
 "@stream": "dns",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205279.953876,
 "uid": "CnOP7t1eGGHf6LFfuk",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 65108,
 "id_resp_h": "10.0.0.4",
 "id_resp_p": 53,
 "proto": "udp",
 "trans_id": 53726,
 "query": "wpad.dmevals.local",
 "qclass": 1,
 "qclass_name": "C_INTERNET",
 "qtype": 1,
 "qtype_name": "A",
 "rcode": 3,
 "rcode_name": "NXDOMAIN",
 "AA": false,
 "TC": false,
 "RD": true,
 "RA": false,
 "Z": 0,
 "rejected": false
}
```
Normalized:
```json
{
 "event_id": "a47b019a-6d0e-5c5c-9e0c-2412f8526dc0",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "7723e20504dde38cfaf6f450b95178d7214ff5f2ae59058157156d39322c2ab1",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "dns",
 "stream_from": "@stream",
 "time_raw": "1588205279.953876",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:07:59.953Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "DNS Activity",
 "class_uid": 4003,
 "activity": "Query",
 "sensor_id": "zeek",
 "network.uid": "CnOP7t1eGGHf6LFfuk",
 "src.ip": "10.0.1.6",
 "src.port": 65108,
 "dst.ip": "10.0.0.4",
 "dst.port": 53,
 "network.protocol": "udp",
 "dns.query": "wpad.dmevals.local",
 "dns.query_type": "A",
 "dns.response_code": "NXDOMAIN",
 "dns.answers": null
}
```

## zeek 8: Network File Activity / Other

Raw:
```json
{
 "@stream": "files",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588206049.32974,
 "fuid": "FVuJe94aUA4f8GHnz6",
 "tx_hosts": [
  "10.0.0.4"
 ],
 "rx_hosts": [
  "10.0.1.6"
 ],
 "conn_uids": [
  "CF37FuG0Jho600cAa"
 ],
 "source": "SMB",
 "depth": 0,
 "analyzers": [
  "MD5",
  "SHA1"
 ],
 "mime_type": "text/ini",
 "filename": "dmevals.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf",
 "duration": 0.0,
 "is_orig": false,
 "seen_bytes": 1098,
 "total_bytes": 1098,
 "missing_bytes": 0,
 "overflow_bytes": 0,
 "timedout": false,
 "md5": "f443c7b00e42c58336e9113c4b92a1ea",
 "sha1": "2bba6ad5a019931834f06dc9a78e6979c9d85faa"
}
```
Normalized:
```json
{
 "event_id": "a6ed06c8-df00-5702-9cdc-4e280be1a2a0",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "f2d7dea66a00438455f3bbcbff5dd29a2bc7e65e31d7341510ed21a3587b3e4b",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "files",
 "stream_from": "@stream",
 "time_raw": "1588206049.32974",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:20:49.329Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network File Activity",
 "class_uid": 4010,
 "activity": "Other",
 "sensor_id": "zeek",
 "file.id": "FVuJe94aUA4f8GHnz6",
 "network.uids": [
  "CF37FuG0Jho600cAa"
 ],
 "src.ips": [
  "10.0.0.4"
 ],
 "dst.ips": [
  "10.0.1.6"
 ],
 "network.service": "SMB",
 "file.name": "dmevals.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf",
 "file.mime_type": "text/ini",
 "file.size": 1098,
 "file.from_originator": false,
 "file.hashes": {
  "md5": "f443c7b00e42c58336e9113c4b92a1ea",
  "sha1": "2bba6ad5a019931834f06dc9a78e6979c9d85faa"
 }
}
```

## zeek 9: HTTP Activity / Other

Raw:
```json
{
 "@stream": "http",
 "@system": "simplerockbuild.simplerock.lan",
 "@proc": "zeek",
 "ts": 1588206741.422844,
 "uid": "CIuXJd14HjYTcRcVD5",
 "id_orig_h": "10.0.1.4",
 "id_orig_p": 60759,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 80,
 "trans_depth": 1,
 "method": "OPTIONS",
 "host": "192.168.0.4",
 "uri": "/webdav",
 "version": "1.1",
 "user_agent": "Microsoft-WebDAV-MiniRedir/10.0.18362",
 "request_body_len": 0,
 "response_body_len": 381,
 "status_code": 401,
 "status_msg": "Unauthorized",
 "tags": [],
 "resp_fuids": [
  "F8lrZP2ZydoIwxilwg"
 ],
 "resp_mime_types": [
  "text/html"
 ],
 "client_header_names": [
  "CONNECTION",
  "USER-AGENT",
  "TRANSLATE",
  "HOST"
 ]
}
```
Normalized:
```json
{
 "event_id": "3f6cb047-7d4f-510f-af1b-b12ee6e18b89",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "b2e7ce8e0eb130707d04bb0da4fca439560566e9729c21ad81a35ebde2c60d15",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "http",
 "stream_from": "@stream",
 "time_raw": "1588206741.422844",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:32:21.422Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "HTTP Activity",
 "class_uid": 4002,
 "activity": "Other",
 "sensor_id": "zeek",
 "network.uid": "CIuXJd14HjYTcRcVD5",
 "src.ip": "10.0.1.4",
 "src.port": 60759,
 "dst.ip": "192.168.0.4",
 "dst.port": 80,
 "http.method": "OPTIONS",
 "http.host": "192.168.0.4",
 "http.uri": "/webdav",
 "http.user_agent": "Microsoft-WebDAV-MiniRedir/10.0.18362",
 "http.status": 401,
 "file.ids": [
  "F8lrZP2ZydoIwxilwg"
 ]
}
```

## zeek 10: Network Activity / Traffic

Raw:
```json
{
 "@stream": "ssl",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588207244.999383,
 "uid": "CqmYNc2kgrFPwKsBc",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 57092,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 8443,
 "version": "TLSv12",
 "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
 "curve": "secp256r1",
 "server_name": "192.168.0.4",
 "resumed": false,
 "established": true,
 "cert_chain_fuids": [
  "F8Dkg427IjHic9HbAf"
 ],
 "client_cert_chain_fuids": [],
 "subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "validation_status": "self signed certificate",
 "resp_certificate_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```
Normalized:
```json
{
 "event_id": "5348b215-1fe6-5130-b260-0d31acc54bb3",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "8dd79cdbf178038d6bd5927f8fe5ff87f07196172f80fec65325abe5d232d556",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "ssl",
 "stream_from": "@stream",
 "time_raw": "1588207244.999383",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:40:44.999Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "CqmYNc2kgrFPwKsBc",
 "src.ip": "10.0.1.6",
 "src.port": 57092,
 "dst.ip": "192.168.0.4",
 "dst.port": 8443,
 "tls.server_name": "192.168.0.4",
 "tls.version": "TLSv12",
 "tls.subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.validation": "self signed certificate",
 "tls.cert_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "tls.ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "tls.ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```

## zeek 11: Network Activity / Traffic

Raw:
```json
{
 "@stream": "conn",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205279.953876,
 "uid": "CnOP7t1eGGHf6LFfuk",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 65108,
 "id_resp_h": "10.0.0.4",
 "id_resp_p": 53,
 "proto": "udp",
 "service": "dns",
 "duration": 0.0015990734100341797,
 "orig_bytes": 36,
 "resp_bytes": 104,
 "conn_state": "SF",
 "missed_bytes": 0,
 "history": "Dd",
 "orig_pkts": 1,
 "orig_ip_bytes": 64,
 "resp_pkts": 1,
 "resp_ip_bytes": 132,
 "orig_l2_addr": "00:0d:3a:13:e3:69",
 "resp_l2_addr": "12:34:56:78:9a:bc"
}
```
Normalized:
```json
{
 "event_id": "3500abdb-e788-59eb-b62e-ae101d795f17",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "199c040242eaabe54fd8f9edfb9a15e3c2ced8e9e65440415d92952a12cb0cec",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "conn",
 "stream_from": "@stream",
 "time_raw": "1588205279.953876",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:07:59.953Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "CnOP7t1eGGHf6LFfuk",
 "src.ip": "10.0.1.6",
 "src.port": 65108,
 "dst.ip": "10.0.0.4",
 "dst.port": 53,
 "network.protocol": "udp",
 "network.service": "dns",
 "network.duration_s": 0.0015990734100341797
}
```

## zeek 12: DNS Activity / Query

Raw:
```json
{
 "@stream": "dns",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205723.303168,
 "uid": "CpV7Zt3oCwUPHHTAX1",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 54192,
 "id_resp_h": "10.0.0.4",
 "id_resp_p": 53,
 "proto": "udp",
 "trans_id": 63294,
 "rtt": 0.001271963119506836,
 "query": "wec.dmevals.local",
 "qclass": 1,
 "qclass_name": "C_INTERNET",
 "qtype": 1,
 "qtype_name": "A",
 "rcode": 0,
 "rcode_name": "NOERROR",
 "AA": true,
 "TC": false,
 "RD": true,
 "RA": true,
 "Z": 0,
 "answers": [
  "10.0.1.10"
 ],
 "TTLs": [
  1200.0
 ],
 "rejected": false
}
```
Normalized:
```json
{
 "event_id": "86d0139f-6d7e-5421-87ca-d508869bc689",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "1f9e30486ec054e1247dfd9e8984f615f2a39dc5822eea82ae47dc6846b72603",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "dns",
 "stream_from": "@stream",
 "time_raw": "1588205723.303168",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:15:23.303Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "DNS Activity",
 "class_uid": 4003,
 "activity": "Query",
 "sensor_id": "zeek",
 "network.uid": "CpV7Zt3oCwUPHHTAX1",
 "src.ip": "10.0.1.6",
 "src.port": 54192,
 "dst.ip": "10.0.0.4",
 "dst.port": 53,
 "network.protocol": "udp",
 "dns.query": "wec.dmevals.local",
 "dns.query_type": "A",
 "dns.response_code": "NOERROR",
 "dns.answers": [
  "10.0.1.10"
 ]
}
```

## zeek 13: Network File Activity / Other

Raw:
```json
{
 "@stream": "files",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588206049.346391,
 "fuid": "FZ7E9x2gD5KHc8KoDg",
 "tx_hosts": [
  "10.0.0.4"
 ],
 "rx_hosts": [
  "10.0.1.6"
 ],
 "conn_uids": [
  "CF37FuG0Jho600cAa"
 ],
 "source": "SMB",
 "depth": 0,
 "analyzers": [
  "MD5",
  "SHA1"
 ],
 "mime_type": "text/ini",
 "filename": "dmevals.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini",
 "duration": 0.0,
 "is_orig": false,
 "seen_bytes": 22,
 "total_bytes": 22,
 "missing_bytes": 0,
 "overflow_bytes": 0,
 "timedout": false,
 "md5": "cc85d7649546d3c0b1607f761b73fec2",
 "sha1": "1a1a10b819f321b91b47d7dd73668406a15992db"
}
```
Normalized:
```json
{
 "event_id": "c815a3b9-6096-5aa2-8d39-fd57d2e20ab9",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "6cc5c329902db04c07cfc3490383236b40d251ebf15b342a278fcd8d02ed3e51",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "files",
 "stream_from": "@stream",
 "time_raw": "1588206049.346391",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:20:49.346Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network File Activity",
 "class_uid": 4010,
 "activity": "Other",
 "sensor_id": "zeek",
 "file.id": "FZ7E9x2gD5KHc8KoDg",
 "network.uids": [
  "CF37FuG0Jho600cAa"
 ],
 "src.ips": [
  "10.0.0.4"
 ],
 "dst.ips": [
  "10.0.1.6"
 ],
 "network.service": "SMB",
 "file.name": "dmevals.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini",
 "file.mime_type": "text/ini",
 "file.size": 22,
 "file.from_originator": false,
 "file.hashes": {
  "md5": "cc85d7649546d3c0b1607f761b73fec2",
  "sha1": "1a1a10b819f321b91b47d7dd73668406a15992db"
 }
}
```

## zeek 14: HTTP Activity / Other

Raw:
```json
{
 "@stream": "http",
 "@system": "simplerockbuild.simplerock.lan",
 "@proc": "zeek",
 "ts": 1588206741.433429,
 "uid": "CIuXJd14HjYTcRcVD5",
 "id_orig_h": "10.0.1.4",
 "id_orig_p": 60759,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 80,
 "trans_depth": 2,
 "method": "OPTIONS",
 "host": "192.168.0.4",
 "uri": "/webdav",
 "version": "1.1",
 "user_agent": "Microsoft-WebDAV-MiniRedir/10.0.18362",
 "request_body_len": 0,
 "response_body_len": 234,
 "status_code": 301,
 "status_msg": "Moved Permanently",
 "tags": [],
 "resp_fuids": [
  "FipFWW2UGkNA19X7Dk"
 ],
 "resp_mime_types": [
  "text/html"
 ],
 "client_header_names": [
  "CONNECTION",
  "USER-AGENT",
  "TRANSLATE",
  "HOST",
  "AUTHORIZATION"
 ]
}
```
Normalized:
```json
{
 "event_id": "a6be4e75-8e48-5fa6-8dc1-be59ad2d03a7",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "d1e3b2c22e4203b58e220481bb7eed7c2d5951e7fe868774ccaf9d184fff6792",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "http",
 "stream_from": "@stream",
 "time_raw": "1588206741.433429",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:32:21.433Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "HTTP Activity",
 "class_uid": 4002,
 "activity": "Other",
 "sensor_id": "zeek",
 "network.uid": "CIuXJd14HjYTcRcVD5",
 "src.ip": "10.0.1.4",
 "src.port": 60759,
 "dst.ip": "192.168.0.4",
 "dst.port": 80,
 "http.method": "OPTIONS",
 "http.host": "192.168.0.4",
 "http.uri": "/webdav",
 "http.user_agent": "Microsoft-WebDAV-MiniRedir/10.0.18362",
 "http.status": 301,
 "file.ids": [
  "FipFWW2UGkNA19X7Dk"
 ]
}
```

## zeek 15: Network Activity / Traffic

Raw:
```json
{
 "@stream": "ssl",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588207245.008368,
 "uid": "CifsuF3AXF0KyXoDVa",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 57093,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 8443,
 "version": "TLSv12",
 "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
 "curve": "secp256r1",
 "server_name": "192.168.0.4",
 "resumed": false,
 "established": true,
 "cert_chain_fuids": [
  "FS6XywghFChuqYxSc"
 ],
 "client_cert_chain_fuids": [],
 "subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "validation_status": "self signed certificate",
 "resp_certificate_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```
Normalized:
```json
{
 "event_id": "01fb2f6b-6977-5525-8879-df7e711c6fe7",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "807000c226a5ff3f005a9d6dee258e8bf22750e615c42c0a64c39c3263e57fef",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "ssl",
 "stream_from": "@stream",
 "time_raw": "1588207245.008368",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:40:45.008Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "CifsuF3AXF0KyXoDVa",
 "src.ip": "10.0.1.6",
 "src.port": 57093,
 "dst.ip": "192.168.0.4",
 "dst.port": 8443,
 "tls.server_name": "192.168.0.4",
 "tls.version": "TLSv12",
 "tls.subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.validation": "self signed certificate",
 "tls.cert_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "tls.ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "tls.ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```

## zeek 16: Network Activity / Traffic

Raw:
```json
{
 "@stream": "conn",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205323.385543,
 "uid": "CvxbPE3MuO7boUdSc8",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 138,
 "id_resp_h": "10.0.1.255",
 "id_resp_p": 138,
 "proto": "udp",
 "conn_state": "S0",
 "missed_bytes": 0,
 "history": "D",
 "orig_pkts": 1,
 "orig_ip_bytes": 229,
 "resp_pkts": 0,
 "resp_ip_bytes": 0,
 "orig_l2_addr": "00:0d:3a:13:e3:69",
 "resp_l2_addr": "ff:ff:ff:ff:ff:ff"
}
```
Normalized:
```json
{
 "event_id": "2b2e61ac-8a3a-504f-9e84-07d5d16a30f7",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "ccd397ad56e45df91f5ee5373a687744e0f17e7779266137111c6d5306b109e8",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "conn",
 "stream_from": "@stream",
 "time_raw": "1588205323.385543",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:08:43.385Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "CvxbPE3MuO7boUdSc8",
 "src.ip": "10.0.1.6",
 "src.port": 138,
 "dst.ip": "10.0.1.255",
 "dst.port": 138,
 "network.protocol": "udp",
 "network.service": null,
 "network.duration_s": null
}
```

## zeek 17: DNS Activity / Query

Raw:
```json
{
 "@stream": "dns",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588205880.051921,
 "uid": "Cpf1lz3JqFa5Kp46T7",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 56542,
 "id_resp_h": "10.0.0.4",
 "id_resp_p": 53,
 "proto": "udp",
 "trans_id": 38631,
 "query": "wpad.dmevals.local",
 "qclass": 1,
 "qclass_name": "C_INTERNET",
 "qtype": 1,
 "qtype_name": "A",
 "rcode": 3,
 "rcode_name": "NXDOMAIN",
 "AA": false,
 "TC": false,
 "RD": true,
 "RA": false,
 "Z": 0,
 "rejected": false
}
```
Normalized:
```json
{
 "event_id": "08bd1548-9463-582b-b656-f57b77e1137b",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "a67061f331fc89eb4405827329a10a0bb21f9f6650bf9be156d68aaf4965a876",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "dns",
 "stream_from": "@stream",
 "time_raw": "1588205880.051921",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:18:00.051Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "DNS Activity",
 "class_uid": 4003,
 "activity": "Query",
 "sensor_id": "zeek",
 "network.uid": "Cpf1lz3JqFa5Kp46T7",
 "src.ip": "10.0.1.6",
 "src.port": 56542,
 "dst.ip": "10.0.0.4",
 "dst.port": 53,
 "network.protocol": "udp",
 "dns.query": "wpad.dmevals.local",
 "dns.query_type": "A",
 "dns.response_code": "NXDOMAIN",
 "dns.answers": null
}
```

## zeek 18: Network File Activity / Other

Raw:
```json
{
 "@stream": "files",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588207244.736422,
 "fuid": "F1v6sJmRC73GU6WT3",
 "tx_hosts": [
  "192.168.0.4"
 ],
 "rx_hosts": [
  "10.0.1.6"
 ],
 "conn_uids": [
  "CpnezL3085IfcJzSAe"
 ],
 "source": "SSL",
 "depth": 0,
 "analyzers": [
  "X509",
  "MD5",
  "SHA1"
 ],
 "mime_type": "application/x-x509-user-cert",
 "duration": 0.0,
 "is_orig": false,
 "seen_bytes": 980,
 "missing_bytes": 0,
 "overflow_bytes": 0,
 "timedout": false,
 "md5": "5258d4eeb5f309de3be1374834e17a60",
 "sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c"
}
```
Normalized:
```json
{
 "event_id": "f9be6fed-24d7-52c5-b55b-ab750fafc68a",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "763947eab442986036f8927a5e16a2f3954163fe3f469cfa32df7a855d6de22e",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "files",
 "stream_from": "@stream",
 "time_raw": "1588207244.736422",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:40:44.736Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network File Activity",
 "class_uid": 4010,
 "activity": "Other",
 "sensor_id": "zeek",
 "file.id": "F1v6sJmRC73GU6WT3",
 "network.uids": [
  "CpnezL3085IfcJzSAe"
 ],
 "src.ips": [
  "192.168.0.4"
 ],
 "dst.ips": [
  "10.0.1.6"
 ],
 "network.service": "SSL",
 "file.name": null,
 "file.mime_type": "application/x-x509-user-cert",
 "file.size": 980,
 "file.from_originator": false,
 "file.hashes": {
  "md5": "5258d4eeb5f309de3be1374834e17a60",
  "sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c"
 }
}
```

## zeek 19: HTTP Activity / Other

Raw:
```json
{
 "@stream": "http",
 "@system": "simplerockbuild.simplerock.lan",
 "@proc": "zeek",
 "ts": 1588206741.444821,
 "uid": "CIuXJd14HjYTcRcVD5",
 "id_orig_h": "10.0.1.4",
 "id_orig_p": 60759,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 80,
 "trans_depth": 3,
 "method": "OPTIONS",
 "host": "192.168.0.4",
 "uri": "/webdav/",
 "version": "1.1",
 "user_agent": "Microsoft-WebDAV-MiniRedir/10.0.18362",
 "request_body_len": 0,
 "response_body_len": 381,
 "status_code": 401,
 "status_msg": "Unauthorized",
 "tags": [],
 "resp_fuids": [
  "FuxAlX38jgLBJvSqvl"
 ],
 "resp_mime_types": [
  "text/html"
 ],
 "client_header_names": [
  "CONNECTION",
  "USER-AGENT",
  "TRANSLATE",
  "HOST"
 ]
}
```
Normalized:
```json
{
 "event_id": "d822502d-5f5c-55fa-8e02-6073017f954a",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "02db2f3034bd07d692e32cbc5f659e2d230b276bc9139fccbf0f64e2e24fd022",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "http",
 "stream_from": "@stream",
 "time_raw": "1588206741.444821",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:32:21.444Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "HTTP Activity",
 "class_uid": 4002,
 "activity": "Other",
 "sensor_id": "zeek",
 "network.uid": "CIuXJd14HjYTcRcVD5",
 "src.ip": "10.0.1.4",
 "src.port": 60759,
 "dst.ip": "192.168.0.4",
 "dst.port": 80,
 "http.method": "OPTIONS",
 "http.host": "192.168.0.4",
 "http.uri": "/webdav/",
 "http.user_agent": "Microsoft-WebDAV-MiniRedir/10.0.18362",
 "http.status": 401,
 "file.ids": [
  "FuxAlX38jgLBJvSqvl"
 ]
}
```

## zeek 20: Network Activity / Traffic

Raw:
```json
{
 "@stream": "ssl",
 "@system": "bobs.bigwheel.local",
 "@proc": "zeek",
 "ts": 1588207245.124479,
 "uid": "C404ljFb2iQkhGlF8",
 "id_orig_h": "10.0.1.6",
 "id_orig_p": 57094,
 "id_resp_h": "192.168.0.4",
 "id_resp_p": 8443,
 "version": "TLSv12",
 "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
 "curve": "secp256r1",
 "server_name": "192.168.0.4",
 "resumed": false,
 "established": true,
 "cert_chain_fuids": [
  "FbBV8u2wjnvn9njob9"
 ],
 "client_cert_chain_fuids": [],
 "subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "validation_status": "self signed certificate",
 "resp_certificate_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```
Normalized:
```json
{
 "event_id": "36ac9842-4a1e-5d64-92bb-c26193e9d486",
 "source_type": "zeek",
 "mapping_version": 3,
 "evidence_file_id": "golden",
 "locator": "line:1",
 "record_sha256": "15009c23067af81b2ac567fadb72fc581e5c1bc06fdf4ff27225b17e0795b9b9",
 "time_corrected": null,
 "uncertainty_ms": null,
 "log_stream": "ssl",
 "stream_from": "@stream",
 "time_raw": "1588207245.124479",
 "time_field": "ts",
 "time_utc_uncorrected": "2020-04-30T00:40:45.124Z",
 "zone_source": "stated",
 "precision_ms": 1,
 "class_name": "Network Activity",
 "class_uid": 4001,
 "activity": "Traffic",
 "sensor_id": "zeek",
 "network.uid": "C404ljFb2iQkhGlF8",
 "src.ip": "10.0.1.6",
 "src.port": 57094,
 "dst.ip": "192.168.0.4",
 "dst.port": 8443,
 "tls.server_name": "192.168.0.4",
 "tls.version": "TLSv12",
 "tls.subject": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.issuer": "emailAddress=synthesize@rempel.group.net,CN=rempel.group.net,OU=synthesize,O=Rempel Group,ST=SC,C=US",
 "tls.validation": "self signed certificate",
 "tls.cert_sha1": "d9105746ea023ecdc6a47e7b4d026d5308525b8c",
 "tls.ja3": "e0fe397a5edfba9a6facc7c7b341f4eb",
 "tls.ja3s": "e35df3e00ca4ef31d42b34bebaa2f86e"
}
```
