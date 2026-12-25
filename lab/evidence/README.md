# ExampleCorp evidence
Known infrastructure: DC1 (domain controller, 10.0.0.5), BKP01 (backup server, 10.0.2.30), SRV-FILES (file server, 10.0.2.10),
WS-ANNA (10.0.1.21, user anna), WS-BOB (10.0.1.22, user bob).
IT runs C:\ProgramData\IT\inventory.ps1 with PowerShell on every workstation each morning.
The nightly backup logs on to SRV-FILES as svc-sync from BKP01 (see context/assets.json, IT-BACKUP-01).
