## MODIFIED Requirements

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
