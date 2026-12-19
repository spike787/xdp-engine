# Tuning the rules from the false alarms you get

When a rule fires on someone it shouldn't, change it from `engine-cli` while
the engine runs. The change lasts across restarts and upgrades; the rule
files stay as they are.

```
engine-cli rules                         every rule: on, off or simulate, its action,
                                         its alerts in the last 7 days, the file it's from
engine-cli rule disable NAME             the rule counts and alerts on nothing
engine-cli rule enable NAME
engine-cli rule simulate NAME            it still alerts, but only records the blocks it would make
engine-cli rule enforce NAME             it blocks again
engine-cli ignore RULE [ADDR] [path=/x] [user=NAME] [for=7d] [note=TEXT]
                                         events matching all of these don't count for RULE
engine-cli ignore * ...                  ... for any rule
engine-cli ignores                       what's ignored now
engine-cli unignore ID
```

Examples:

```
engine-cli ignore HTTP_SQLI path=/search note=our search box takes SQL-looking text
engine-cli ignore MYSQL_LOGIN_GUESSING 172.18.0.0/16 note=the app containers
engine-cli ignore * 198.51.100.7 for=2d note=this week's penetration test
engine-cli ignore SUDO_PASSWORD_GUESSING user=ci-runner
engine-cli rule simulate HTTP_ANOMALY
```

- An ignore needs at least one of an address or range, `path=` (that path
  and everything under it, for web rules) or `user=`. To turn a whole rule
  off, `rule disable` it.
- `for=` takes `30m`, `24h`, `7d` or `2w`; without it the ignore stays until
  `unignore`.
- Simulate is the way to try a rule you're unsure of: it shows up in alerts
  and the dashboard with what it would have blocked.
- An ignored event still happens and is still stored; only the rule doesn't
  count it. An address you never want blocked at all is better allowed:
  `engine-cli allow ADDR`.

The changes are kept in the state folder (`/var/lib/xdp-engine/state/tuning.yaml`).
To change a rule's threshold or window, edit `rules.yaml` (or copy a pack to
`/etc/xdp-engine/packs/` and edit it) and run `engine-cli reload`.
