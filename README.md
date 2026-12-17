# albox-registry

Preference declaration validation and a Unix-socket registry service for Albox.
Declarations are TOML files named `/etc/albox-preference/<owner>.toml`; use
`albox-registry check --allow-nonroot-owner DIR` while constructing an image, and
`albox-registry check DIR` from the daemon. The daemon stores every value in
SQLite at `/mnt/data/albox/registry/registry.db`, using rollback journaling,
` synchronous=FULL`, and mode 0600. `meta.boot_id` records
`/proc/sys/kernel/random/boot_id`; temporary keys persist across service restarts
in one device boot and reset atomically to their declared defaults at the next
boot. Persistent keys do not reset. `meta.event_epoch` advances at each service
start, so subscribers can detect a restart and obtain a fresh snapshot.

`albox-registry serve` starts the service. `get KEY` and `set KEY VALUE` use
only IPC; JSON values are parsed first, and unquoted non-JSON input is a string.
