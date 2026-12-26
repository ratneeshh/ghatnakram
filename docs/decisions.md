# Decisions
- winjson source type: one export file mixes Sysmon and Security events.
- Sensor is set per mapping entry, not per file.
- Added process.parent_pid and process.parent_path to the schema.
- RawRecord has no raw_time: the mapping chooses the time field.
- fallback_time gives unmapped events a time; zone is declared, else marked assumed.
