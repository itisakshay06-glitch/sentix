# Heal: the two steps that needed a human (both now done)

> **Status:** 2.1 (Jenkins job) and 2.2 (real firewall in Windows Sandbox) were completed; see
> `docs/evidence/sandbox-firewall-result.txt` (14/14) and Jenkins build #2 (SUCCESS). The instructions below
> remain so the steps can be repeated.

Code for Heal is done and tested (probes, snapshot and drift repair, chaos-hardened healer,
SecurityMonitor intake). Two roadmap steps cannot be completed by an unattended session.

## 2.1 Make Jenkins run the pipeline

1. **Restart the service so it sees Python** (needs admin). In an *elevated* PowerShell:
   ```powershell
   Restart-Service Jenkins
   ```
2. Open http://localhost:8080 and finish the unlock wizard. The initial admin password is in
   `initialAdminPassword` under the Jenkins home folder (the wizard shows the path).
3. **New Item** -> name `sentix` -> **Pipeline** -> OK.
4. Pipeline definition: *Pipeline script from SCM* -> Git -> repository URL
   `https://github.com/itisakshay06-glitch/sentix.git` (a private repo needs a Jenkins credential
   with a GitHub token that has read access), branch `*/main`, script path `Jenkinsfile`.
5. **Build Now**. Expected: stage *Test* runs all unit tests, stage *Dry-run heal* prints
   `applied / rejected / rejected` and `audit chain intact: True`.

Pass criterion: green build with the test count in the log.

## 2.2 Real firewall changes, in a VM only

`WindowsFirewall(dry_run=False)` runs `netsh advfirewall`. Never test it on your daily machine.

1. Create a Windows VM (Hyper-V or VirtualBox), take a **snapshot**, and make sure you can reach it
   through a path that the test will not block (console access, or an allow-rule for your host IP).
2. Copy the repo in, install Python 3.12, open an **elevated** PowerShell.
3. Safe sequence:
   ```powershell
   python -c "from sentix.firewall import WindowsFirewall as W; import ipaddress as i; f=W(dry_run=False); ip=i.ip_address('203.0.113.77'); f.block(ip); print(f.is_blocked(ip), f.list_blocked()); f.unblock(ip); print(f.list_blocked())"
   ```
   Expected: `True {'203.0.113.77'}` then `set()`. `203.0.113.0/24` is documentation space, so this
   cannot cut real traffic.
4. Then run the drift and chaos scenarios against the real backend and confirm the VM stays reachable.
5. Revert the snapshot when done.

Pass criterion: block / verify / unblock / drift repair all work on real `netsh`, VM stays reachable.

## Why these are not automated here

Restarting a Windows service needs UAC elevation, which an unattended session cannot approve, and
changing a live firewall is exactly the kind of action that should be done on purpose, in a VM, by
the person who owns the machine.

## 2.2 (updated): the real-firewall test now runs in Windows Sandbox

Windows Sandbox is a throwaway VM, so firewall rules it creates vanish when it closes. It has been enabled on this
machine; it needs **one Windows restart** to become active. After that:

1. Double-click `sandbox\sentix-firewall.wsb`. The sandbox opens and runs `sandbox\firewall_realtest.py` by itself.
   (The project and Python are mapped in read-only; only `C:\Users\USER\Downloads\sentix-sandbox-out` is writable.)
2. When it finishes, read `C:\Users\USER\Downloads\sentix-sandbox-out\result.txt` and `result.json`.
   Expected: every line starts with `PASS`, ending with `N/N checks passed`.
3. Close the sandbox window. Nothing it did persists.

The script refuses to run anywhere except Windows Sandbox (it checks the sandbox's built-in user name), so running
it by hand on this laptop does nothing.

Checks it makes on the real `netsh`: IPv4 block/verify/unblock; IPv6 /64 rule accepted; signed command applied;
TTL sweep removes the rule; a failed health probe rolls the rule back; drift repair removes a rogue rule;
traffic to 1.1.1.1:443 still flows; no rules left behind.
