# sandbox-backends Specification

## Purpose

Sandboxed execution is defined behind one protocol so the same proof runs locally today
and in a stronger isolation tier later without changing the pipeline. Every backend
enforces the same containment: bounded time and resources, no ambient network, and inputs
staged in rather than mounted from the host.

## Requirements

### Requirement: Backend protocol with selectable tiers

Sandboxed execution SHALL be defined behind a `SandboxBackend` protocol with a local
subprocess backend and a container backend selectable by configuration. A cluster-job
backend is planned.

#### Scenario: Backend is selected by configuration

- **WHEN** a sandbox backend is configured
- **THEN** proof execution uses that backend without pipeline changes

### Requirement: Bounded, isolated execution

Every backend SHALL enforce hard time and resource limits, run without ambient network access, and stage inputs into the sandbox, never mounting host paths. The local backend's process limit SHALL be the invoking user's current process count plus a fixed allowance. A run whose limit cannot be applied SHALL be refused before anything executes; the error names the cause. The kernel does not enforce it for privileged processes; platforms without the resource module behave as today.

#### Scenario: Execution is time-bounded

- **WHEN** a sandboxed command exceeds its deadline
- **THEN** it is terminated

#### Scenario: No ambient network

- **WHEN** sandboxed code attempts network access it was not explicitly granted
- **THEN** the access is not available

#### Scenario: Sandboxed forks work on a busy account

- **WHEN** the invoking user already runs more processes than the allowance and a sandboxed command starts another process
- **THEN** the command succeeds and `LocalSubprocessSandbox.run` returns an ordinary `SandboxResult`

#### Scenario: The process cap holds

- **WHEN** a sandboxed command keeps starting processes that stay alive
- **THEN** it starts no more than the allowance plus the drift margin named in the design, and the next start is refused by the kernel with `EAGAIN`

#### Scenario: Unappliable process limit refuses the run

- **WHEN** the process limit cannot be applied or the process count cannot be measured — no limit up to the inherited hard limit admits a fork, or the computed limit exceeds the inherited hard limit
- **THEN** `LocalSubprocessSandbox.run` raises `SandboxLimitError` naming the cause before the command process starts, and no `SandboxResult` is returned

#### Scenario: CPU and address-space limits unchanged

- **WHEN** a sandboxed command reports its own resource limits
- **THEN** its CPU-time limit is 10 seconds and its address-space limit is 512 MB, as before

### Requirement: Egress pinning for live proof

When a live proof requires network access it SHALL be governed by a destination-set policy that allows only the authorized destinations. A compromised sandbox SHALL NOT be able to reach any destination outside the policy's declared sets.

#### Scenario: Sandbox reaches only the authorized target

- **WHEN** live-proof network access is enabled with a destination-set policy
- **THEN** egress is limited to the destinations declared in the policy and no other host

#### Scenario: Empty policy permits no egress

- **WHEN** the destination-set policy has zero destination sets declared
- **THEN** no network egress is available

### Requirement: Per-destination-set egress policy

Sandbox egress SHALL be governed by a policy of named destination sets, not a single target endpoint. Each destination set SHALL declare allowed domains and/or IPs for one category of outbound traffic; any destination not in any set SHALL be denied.

#### Scenario: Multi-destination policy reaches canary and target

- **WHEN** a policy has destination sets for `target-host` and `canary-listener`
- **THEN** sandboxed code can reach both sets' declared destinations and no other host

#### Scenario: Destination not in any set is blocked

- **WHEN** sandboxed code attempts to reach a destination not declared in any destination set
- **THEN** the connection is refused at the sandbox tier

### Requirement: DNS rebinding protection

Every destination domain in a destination set SHALL be resolved to IP addresses once at policy construction. Re-resolution during sandbox execution SHALL be rejected; only the initially-resolved IPs SHALL be reachable.

#### Scenario: Domain re-resolution is rejected

- **WHEN** sandboxed code causes a DNS re-resolution of a policy domain mid-execution
- **THEN** the re-resolution is not honored and only the initially-resolved IPs remain reachable

#### Scenario: Policy construction resolves once

- **WHEN** a destination-set policy is built at scan start
- **THEN** all domain entries are resolved to IPs exactly once and the resolution is frozen for the policy lifetime

### Requirement: Tier-level policy enforcement

Every sandbox tier SHALL enforce destination-set policies at its isolation boundary. Tier 2 (ContainerSandbox) SHALL restrict network access to the union of resolved destination-set IPs. Tier 3 (K8sJobSandbox) SHALL enforce via NetworkPolicy with egress rules matching the resolved destination sets.

#### Scenario: ContainerSandbox enforces per-destination-set policy

- **WHEN** ContainerSandbox runs with a destination-set policy
- **THEN** the container's network namespace permits only the resolved destination IPs

#### Scenario: K8sJobSandbox enforces via NetworkPolicy

- **WHEN** K8sJobSandbox runs with a destination-set policy
- **THEN** a NetworkPolicy is applied that permits egress only to the resolved destination IPs

### Requirement: Container sandbox containment

Every `ContainerSandbox` run SHALL enforce four kernel/engine walls: a process cap, a read-only container filesystem with a writable work-dir mount and a writable temporary directory, an empty capability set, and no-new-privileges. The user remains uid 0; the memory cap and network rules are unchanged. Each wall is disabled only by its own explicit constructor value. An engine refusal of a wall SHALL fail the run naming the engine's error, with nothing executed.

#### Scenario: The process beyond the allowance is refused

- **WHEN** a sandboxed command starts more processes than the allowance (`DEFAULT_PIDS_LIMIT`)
- **THEN** starts up to the allowance succeed and the kernel refuses the next start, and the refusal surfaces in the command's stderr

#### Scenario: Writes inside the container filesystem are refused

- **WHEN** the payload writes to the container's own filesystem outside the work-dir mount and the temporary directory
- **THEN** the write is refused as read-only

#### Scenario: The work directory and temporary directory are writable

- **WHEN** the payload creates a file in the mounted work directory, modifies a staged input file, or writes in the temporary directory
- **THEN** each write succeeds

#### Scenario: Capability-requiring operations are refused

- **WHEN** the payload attempts `chown` to another user, `setuid`, or a raw socket
- **THEN** each attempt is refused, because the capability set is empty

#### Scenario: The canary rule holds

- **WHEN** a canary is active
- **THEN** a raw socket is refused

#### Scenario: A setuid binary gains no privilege

- **WHEN** the payload executes a setuid binary from the image
- **THEN** the process's `NoNewPrivs` is 1, its effective capability set stays empty, and the binary's privileged operations are refused

#### Scenario: An engine refusal fails the run

- **WHEN** the engine refuses one of the wall flags
- **THEN** the run fails with the engine's error named, no target command executes, and no unhardened fallback command is attempted

#### Scenario: A default run carries all four walls

- **WHEN** `ContainerSandbox` runs with default construction
- **THEN** the engine command carries the process cap, the read-only root with a writable exec-capable temporary mount, `--cap-drop ALL`, and `--security-opt no-new-privileges`

#### Scenario: Each opt-out disables only its own wall

- **WHEN** one wall's explicit opt-out value is set on the constructor
- **THEN** that wall is absent from the engine command and the other three remain

#### Scenario: Honest proofs run under the walls

- **WHEN** the egress-policy, canary-proof and browser-worker live modules run under the default walls where their images are present
- **THEN** they pass

#### Scenario: A binary built in the temporary directory runs

- **WHEN** the payload builds an executable in the temporary directory and runs it
- **THEN** it executes, because the temporary mount permits execution
