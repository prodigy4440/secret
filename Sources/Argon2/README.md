The authors' reference code for Argon2, which makes guessing a passphrase slow. Unchanged files from
https://github.com/P-H-C/phc-winner-argon2, release 20190702, commit
62358ba2123abd17fccf2a108a301d4b52c01a7c. `check.sh` compares them with `SHA256SUMS`.

Only what Argon2id needs is here: no command line, no tests and no version for certain processors. It is
built without threads. `include/module.modulemap` is ours. The license is in `LICENSE`.
