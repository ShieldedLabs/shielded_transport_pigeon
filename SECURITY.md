# Security policy

Report vulnerabilities in Shielded Transport Pigeon (STP) through the Shielded Labs security disclosure group on Signal.

## Report a vulnerability

1. Join the group: <https://signal.group/#CjQKICZtmwnx-qJlNzqu9ACZno_s9hMZhELfjod-KBGXVXxUEhA-p8Ai5BgwAVVllZvDV6tb>
2. The group is a triage waiting room. After admission, say only that you have a report. Keep the details out of the waiting room.
3. Shielded Labs moves you into a private group with the relevant people. Disclose the details there.
4. Shielded Labs then removes you from the waiting room.

Keep vulnerability details out of public issues, pull requests and discussions until Shielded Labs agrees to disclosure.

## Scope

All implementations in this repository (`stp_rust/`, `stp_c/`, `stp_brevis/`, `stp_eight/`) and the wire protocol in [PROTOCOL.md](PROTOCOL.md).

The post-quantum handshake and data path are not ready for production use (see the [README](README.md)). Reports about them are still welcome.
