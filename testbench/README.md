# Attack testbench

Ten scripted attacks against xdp-engine. What each one shows, and the
last results: [docs/testbench.md](../docs/testbench.md).

- **1, 2, 3, 4, 8 (log replay)**, anywhere, no root:

  ```bash
  make replay-cli
  ./testbench/run_log_scenarios.sh
  ```

- **5, 6, 7, 9, 10 (packets)**, in the isolated multi-host lab only:
  [lab_scenarios/README.md](lab_scenarios/README.md).
- **All ten live on one machine** (`bouncer-xdp` on `lo`, every attack
  against 127.0.0.1), which the dataset generator also uses:
  `sudo ./testbench/run_demo.sh start`, then
  `./testbench/run_demo.sh scenario N` for N from 1 to 10, `check`, and
  `sudo ./testbench/run_demo.sh stop`.
- **A labeled dataset** of real connections made on this machine:
  [dataset/README.md](dataset/README.md).
- **False alarms on real software** (nginx, OpenSSH, WordPress, Gitea and
  Juice Shop, used by real browsers): [lab/README.md](lab/README.md).

To see the whole stack block attacks on a private virtual network, with
the dashboard: `sudo make demo`.
