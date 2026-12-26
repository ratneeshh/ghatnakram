# Normalization
Parser (bytes, hash, decoded fields) -> mapping entry chosen by (channel, event id) -> event.
- mapped: an entry exists and all conversions work.
- unmapped: no entry; kept with all original fields.
- rejected: unreadable line, missing time, or a value that will not convert; reason kept.
Event id = UUID5(file hash, line, line hash), so a re-run gives the same ids.
A missing or "-" value becomes null; nothing is guessed.
- Limits: a multi-line value keeps only its first line. A crafted command line can fake fields that come after it (User, Hashes, parent fields).
