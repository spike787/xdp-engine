# Configuration

## Files

| File | Purpose |
|---|---|
| `rules.yaml` | Detection rules: what to count, thresholds, windows, severities, block or alert ([rule options](detection.md#rules-and-playbooks-what-each-setting-does)) |
| `playbooks.yaml` | What happens per rule: enrich, block (with an escalation ladder), notify, record |
| `known_ips.txt` | Optional. `ADDR_OR_RANGE label` per line: the label is attached to alerts from those sources (enrich step). It doesn't allow or block anything |
| `blocklist.txt` | Optional. One address or range per line (from a threat feed, say): alerts from them are labelled `in_public_blocklist`. It doesn't block by itself |
| `parsers/s01-parse/*.yaml` | Per-log-source parsers ([detection](detection.md)) |
| `packs/*.yaml` | Rule packs: more services, each with its log, parser and rules ([packs](packs.md)) |
| `lists.yaml` | Blocklists and the provider database in use; written by `sudo xdp-engine list on\|off NAME` and `providers on\|off`. Not shipped ([lists](lists.md)) |
| `packs.yaml` | The packs in use; written by `sudo xdp-engine pack on\|off NAME`. Not shipped, so an upgrade never touches it |
| `xdp-engine.env` | Services only: interface, Local API tokens, engine and bouncer options, webhook, Telegram and email settings ([integrations](integrations.md)). `install.sh` writes it once and never overwrites it |

## Where they live

As services, everything is in `/etc/xdp-engine/`. Edit there, check, and
apply without a restart:

```bash
sudo nano /etc/xdp-engine/rules.yaml
/opt/xdp-engine/engine --check-config /etc/xdp-engine
sudo systemctl reload xdp-engine
```

A reload keeps the counts of every rule whose counting didn't change, so
raising a threshold doesn't forget who was halfway there. Changes to
`xdp-engine.env` or the parsers need `sudo systemctl restart xdp-engine`.

Upgrades (`sudo ./install.sh` again) replace only files you didn't
change. A file you changed is kept, and if the new version changes its
default too, the new default is put beside it as `<file>.new` for you to
compare. The defaults of the installed version are in
`/opt/xdp-engine/config/`, never edited.

Run by hand, the engine looks for `config/` in the folder it's started
from, then next to its own folder (`build/../config`), then inside it;
`--config-dir DIR` (or `--check-config DIR`) names one.
