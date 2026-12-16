On Linux, a remote `mnscloud-agent` update is scheduled outside the running Agent and records its
progress in `/var/lib/mnscloud/agent/self-update-result.json`; the updater writes `started`,
`succeeded`, or `failed` atomically with the failing step, exit code, and a sanitized output tail,
while the next Agent startup or resource-usage tick reports failures once and confirms a successful
update only after the running version matches the target ref.
