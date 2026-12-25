---
name: soc-respond
description: Carry out the one containment action named in an "ACTION: <action> <target>" task.
---
# Response

Your task title is `ACTION: <action> <target>`. A human has already reviewed it: if it needed approval, it only
reaches you after a person released it, and that release is the approval.

1. Run `soc act <action> <target> --reason "<why the incident warrants it>"` exactly once.
2. If it succeeds, call complete with the result.
3. If it is refused, do not retry and do not try another command. Call complete with a summary that starts
   `REFUSED:` and quotes the refusal, so the operator can decide.
