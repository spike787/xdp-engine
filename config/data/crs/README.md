# OWASP Core Rule Set data files

These lists are copied unchanged from the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) (`rules/`,
commit 5623d6e4c13e0bbe5a3d72f046518fcab3d2d46d of 2026-12-15), under the
Apache License 2.0 (`LICENSE` beside this file).

| File | CRS rule | Used for |
|---|---|---|
| `restricted-files.data` | 930130 | `http_sensitive_file`: a request for `.git/`, `.env`, `.aws/`, backups and config files. Entries starting with `.` count fully, the rest weakly |
| `lfi-os-files.data` | 930120 | `http_traversal`: the operating-system files a traversal reaches for |
| `unix-shell.data` | 932160 | `http_cmdi`: the Unix commands, from its `bin/NAME` entries |
| `php-function-names-933150.data` | 933150 | `http_php`: PHP functions called in an injected value |
| `java-classes.data` | 944130 | `http_ssti`: Java classes in an injected expression |
| `scanner-user-agents.regex` | 913100 | `http_scanner`: security scanners' User-Agents. The CRS keeps this one as a pattern in the rule itself; the file holds that pattern unchanged |

To refresh them, copy the newer files from the CRS `rules/` folder (and
rule 913100's pattern from `REQUEST-913-SCANNER-DETECTION.conf`), and
update the commit above. The engine reads them at start and on reload
(`src/engine/web_data.h`).
