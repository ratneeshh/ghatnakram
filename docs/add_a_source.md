# Add a source
1. Open a real file and note its fields and time format.
2. New format: add engine/parsers/<name>.py yielding RawRecord, and list it in engine/ingest.py and vault SOURCE_TYPES.
3. Add an entry to mappings/<source>.yaml: selector, class, time, map. A new log type in a known format needs only this.
4. Run `python -m engine.mapping_docs`, then `python -m unittest`.
5. Parse a real file and check that mapped + unmapped + rejected equals records read.

Trial: Zeek smb_files needed one YAML entry and one time converter (epoch_utc). Written by Claude; not timed.
