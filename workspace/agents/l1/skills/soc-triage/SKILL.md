---
name: soc-triage
description: Triage one ExampleCorp alert, record a tp/fp verdict, and open an incident for a real attack.
---
# Alert triage

1. Read the alert in your task. Note its ID, host, time and what it actually observed.
2. Run `soc context` once: it lists known infrastructure, normal IT activity and approved logons.
3. Find the event behind the alert: `soc search "<distinctive text from the alert>" --host <HOST>`.
   Then look at what happened just before and after on the same host: `soc search "<UTC date and minute>" --host <HOST>`.
4. Compare with what is known to be normal:
   - A logon by a service account is normal only if workstation, IP address AND authentication method all match an
     approved logon in `soc context`. If any one differs, it is suspicious: look for a service install (EventID 7045)
     on the same host within two minutes after it; that confirms an attack.
   - A script or process documented as normal IT activity is fp, even if its command line looks unusual.
   - If there is no 7045, look for other suspicious activity after the logon. If you find none, escalate.
5. Judge THIS alert only: the same host, the same process or logon, within minutes. Bad activity elsewhere is context
   to mention, not a reason to call this alert tp.
6. Decide:
   - Evidence of an attack: `soc verdict <ALERT-ID> tp --reason "<what you saw, the file:line, why it matters>"`.
   - A documented harmless cause that fully matches: the same command with `fp`.
   - Neither, or the evidence conflicts: `soc escalate <ALERT-ID> --why "<what you checked, what is missing>"`, then go to step 8.
7. If it is tp, open the incident: `soc incident <ALERT-ID> --summary "<what happened and why it matters>"`.
8. Call complete with a two-line summary.
