## ADDED Requirements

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
