# Changelog

## 0.1.0

- Sync client on paramiko: verified host keys, atomic uploads, verified resume, read-back
  checksums, retries, recursive transfers.
- Async client on asyncssh (`sftpx[async]`) with the same host-key policy.
- Fixed before release, after a review: packets of two threads could mix after a read that stopped
  early; the async client ignored ssh-agent and allowed GSS key exchange, which skips `known_hosts`;
  a source changed within the same second could be resumed; a replacement that failed halfway did
  not say where the old file was; a transfer started in a `get` callback stalled the outer one; a stuck
  ssh-agent ignored `connect_timeout`.
- `sftpx.compat`, shaped like pysftp 0.2.9.
- `python -m sftpx.codemod` to move imports from pysftp.
