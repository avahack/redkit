# bug-bounty kit

Recon and scanning scripts for bug-bounty workflows. Stay within program scope.

## Scripts

| Script | Purpose |
|---|---|
| `recon.sh` | Subdomain enum (`subfinder`/`amass`/`assetfinder`/`crt.sh`), live-host probing (`httpx`), URL collection (`gau`/`waybackurls`/`katana`), param/file mining, nuclei, and screenshots |
| `takeover.sh` | Checks a host or list for dangling CNAMEs and unclaimed service fingerprints |
| `nuclei-scan.sh` | Wrapper for nuclei with scope filtering and `SUMMARY.md` integration |

## Typical flow

```bash
./recon.sh -d target.com
./takeover.sh -l ../output/bb-target.com-*/subdomains.txt
./nuclei-scan.sh -l ../output/bb-target.com-*/live_urls.txt -s high,critical
```

Check `SUMMARY.md` in each output folder for subdomain counts, live hosts, and promoted findings.

## Manual follow-ups

```bash
cat urls.txt | gf xss | qsreplace '"><svg onload=alert(1)>' | httpx -silent -mc 200
cat urls.txt | dalfox pipe
```

Drop custom wordlists into `wordlists/` if needed; `webscan.sh` automatically uses `/usr/share/seclists/Discovery/Web-Content/common.txt` when present.
