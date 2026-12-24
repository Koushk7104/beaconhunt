# beaconhunt

Find malware beacons in connection logs: programs that call the same server on a steady timer.

[![tests](https://github.com/Koushk7104/beaconhunt/actions/workflows/tests.yml/badge.svg)](https://github.com/Koushk7104/beaconhunt/actions/workflows/tests.yml)

```text
$ beaconhunt scan examples/conn.csv
 91/100  10.0.0.25 -> 203.0.113.66:443  every 299.7s, jitter 5%, 48 connections, about 412 bytes
25 connection pairs, 1 possible beacon
```

Malware often checks in with its controller every few minutes. People do not browse on a timer, so the steady rhythm stands out even when the traffic is encrypted.

## Install

Needs Python 3.10 or newer and nothing else. Works on Windows and Linux.

```sh
pip install git+https://github.com/Koushk7104/beaconhunt
```

Or download `beaconhunt.py` and run `python beaconhunt.py`. If Windows blocks the `beaconhunt` command, `python -m beaconhunt` does the same.

## Use

```sh
beaconhunt scan conn.log                          # a Zeek conn.log (TSV or JSON)
beaconhunt scan connections.csv                   # or CSV with time,src,dst,port,bytes
beaconhunt watch conn.log --allow 192.0.2.10      # follow live, skip a known server
```

## How it works

For each source, destination and port, it scores how regular the gaps are (60%), how steady the sizes are (20%) and how many connections there were (20%). It uses medians, so one long gap, such as a laptop asleep overnight, does not hide a beacon.

## How well it does

Measured on simulated traffic with 30 connections per pair, 400 runs per row, at the default score of 70:

| Timing variation | Beacons reported |
| --- | --- |
| up to 20% | 100% |
| 30% | 92% |
| 40% | 43% |
| 50% | 12% |

None of 2,000 random, human-like patterns of the same length were reported. With only 10 connections it is weaker: 88% at 20% variation, and 1 false alarm in 2,000.

## Limits

- These figures come from simulations, not real malware traffic.
- Honest software also runs on timers: update checks, monitoring, time sync. Expect those, and use `--allow` for them.
- Beacons with heavy random delays, or ones that rotate between servers, will be missed.

## Tests

```sh
python -m unittest discover -s tests
```

## License

[MIT](LICENSE)
