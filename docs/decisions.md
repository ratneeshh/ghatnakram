# Decisions
- winjson source type: one export file mixes Sysmon and Security events.
- Sensor is set per mapping entry, not per file.
- Added process.parent_pid and process.parent_path to the schema.
- RawRecord has no raw_time: the mapping chooses the time field.
- fallback_time gives unmapped events a time; zone is declared, else marked assumed.
- If the time field is missing, fields are read from Message (first occurrence wins, structured fields take priority) and the event is labelled fields_from: Message.
- Zeek log type comes from @stream, else the file name; the event records which. host stays empty for Zeek.
- auditd record = lines sharing audit(time:serial), hashed joined by newline; closed after 1000 lines; later lines are marked split. Full launch join is tested on synthetic data only.
- Limitation: ausearch -i (interpreted) output is rejected; raw audit.log only.
