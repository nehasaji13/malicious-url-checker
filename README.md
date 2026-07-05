# Malicious URL Checker

A Java tool that checks whether a URL looks safe, suspicious, or malicious. It uses a custom Bloom filter to instantly catch known bad URLs, and a keyword + structure-based scoring system for anything new.

## How it works

1. You type in a URL
2. It gets cleaned up (normalized) and checked against a Bloom filter of known malicious URLs
3. If it's not already known, the tool scores it based on things like:
   - suspicious keywords (`login`, `verify`, `bank`, `exploit`, etc.)
   - whether the host is a raw IP address instead of a domain
   - unusually long domains/paths or too many subdomains
4. Based on the score, it's labeled SAFE, SUSPICIOUS, or MALICIOUS — and saved, so the next check on that URL is instant

## Example

```
Enter URL to check: http://199.88.77.66/admin/login

Risk Score: 65
Result: SUSPICIOUS
Reason:
 - Contains suspicious words: 'login' (+40)
 - Host is an IP address (+25)
```

## Why a Bloom filter

It's a super memory-efficient way to check "have I seen this before?" without storing every URL in full — perfect for large blocklists. This one uses double hashing to simulate multiple hash functions with just two.

## Files

- `Bloomfilters.java` — the Bloom filter (bit array, hashing, add/contains)
- `MaliciousURLChecker.java` — scoring, normalization, saving/loading results
- `URLValidator.java` — checks the URL is properly formatted
- `CheckResult.java` — holds the result (score, message, reasons)
- `Sample.java` — the interactive command-line program
- `malicious_urls.txt` — sample data from past runs

## Running it

Run `Sample.java` and enter URLs one at a time. Type `exit` to quit.

## What could be better

- Keyword list is static right now, could be made configurable
- No internet-connected threat feed — it's purely heuristic-based
- Bloom filters can't remove entries once added, so false positives are possible (false negatives aren't)
