# Security policy

blood-milenage is pre-alpha software for the pre-alpha Blood language, meant for lab use. It handles
authentication keys, and the mock HSS reads bytes from whoever connects to it. A wrong result, a key that
leaks, or a crash or stall on crafted input is worth reporting.

## Reporting a problem

Please report it privately through GitHub: open the repository's **Security** tab and choose **Report a
vulnerability** (<https://github.com/hyavari/blood-milenage/security/advisories/new>). Include the bytes of
a message that triggers it if you can. Please do not open a public issue for a problem that could expose
keys or stop the server.

I will answer within a few days and fix confirmed problems in the next release.

## Scope

- In scope: `milenage/`, `milenage-hw/` and `mock-hss/`.
- Already known, listed under Limits in the README: no TLS or peer authentication, sequence numbers that
  anyone who can connect can advance or rewind, and secrets that are not wiped from every temporary copy.
- Out of scope: the benchmark programs in `bench/` and `milenage-bench/`, and problems in Blood, Go, C
  libraries or the other projects this one is compared with.

## Supported versions

Only the latest tagged release and the default branch. Blood has no backward compatibility before 1.0.
