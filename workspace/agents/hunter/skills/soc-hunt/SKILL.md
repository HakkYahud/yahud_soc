---
name: soc-hunt
description: Sweep every host for the recorded indicators, then find where the attacker moved next.
---
# Hunt

Golden rule: save as you go. You can be stopped at any time; anything not recorded is lost.
Work one indicator at a time: search it, record what you found, then move to the next.

## Part 1: sweep
1. Run `soc findings` and list every recorded IOC.
2. For each IOC: `soc search "<value>"`, then for each host where it appears record up to three telling lines:
   `soc hit <value> --host <HOST> --evidence "<file:line>" --note "<event type and UTC time: what it shows>"`
   - The host is the one whose folder holds the line: a line in hosts/DC1/dns.jsonl is a DC1 hit.
   - Say what kind of sighting it is. A file on disk is not an execution; a DNS lookup is not a connection.
   - Lines under network/ belong to no host: mention them in your summary only.

## Part 2: pivot (where did the attacker go next?)
Don't wait for an IOC to show you: the next host often holds none of the known indicators. Look actively:
3. On every other host, search new services: `soc search '"EventID": 7045' --host <HOST>`.
4. For each install after the first compromise, read the remote logon just before it on the same host:
   `soc search "<UTC date and minute of the install>" --host <HOST>` and find EventID 4624 with LogonType 3.
   Its TargetUserName is the account used; its WorkstationName is where the attacker came FROM.
   Ignore logons that match an approved logon in `soc context` exactly (workstation, IP and method).
5. The new host is the DESTINATION: the host whose log holds the 4624 and the 7045. Record it at once, and the account:
   `soc lead <HOST> --why "<file:line of the 4624> and what to check next"`
   `soc lead <ACCOUNT> --why "<file:line of the 4624>"`
   The source host is usually already known to be compromised: it is not a new lead.
6. The program the new service runs (its ImagePath) is the likely second stage. Search its name on that host to get its
   SHA256 from the Sysmon Hashes field, then `soc ti file <SHA256>`. If threat intel does not know it:
   `soc ioc sha256 <SHA256> --source "<file:line>"` and `soc escalate <SHA256> --why "<unknown to TI; where; what to analyse>"`.
7. Record hits on the new host for everything the second stage did (connections, files, processes).
8. File one follow-up for the new host: `soc hunt <HOST> "<question to test>" --evidence "<file:line of the 4624 or 7045>"`.
   Also file one for any other host where a malicious file RAN, even without a remote logon: cite its process start
   (EventID 1). The file, hash or path must already be recorded with `soc ioc`. A file only received does not qualify:
   record it as a hit.
9. Before finishing, run `soc findings` and record anything you found but did not save. Then call complete.
