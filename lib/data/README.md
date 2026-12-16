# Vendored data

## takeover_fingerprints.json

Subdomain-takeover fingerprint database used by `lib/takeover_fp.py`
(`./pentest.sh takeover`, and the takeover check inside `./pentest.sh web`).

- **Source:** [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) — the "Can I take over XYZ?" project.
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0).
- Vendored so the toolkit stays offline-first. Refresh it with:

  ```sh
  curl -s https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json \
    | python3 -m json.tool > lib/data/takeover_fingerprints.json
  ```

Each entry: `service`, `cname` (list of CNAME substrings), `fingerprint`
(HTTP-body marker, or `"NXDOMAIN"`), `nxdomain` (bool), `status`
(`Vulnerable` / `Edge case` / `Not vulnerable`), and `vulnerable` (bool).
