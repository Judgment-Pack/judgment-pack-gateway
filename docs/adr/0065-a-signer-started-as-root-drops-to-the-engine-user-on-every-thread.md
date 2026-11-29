---
status: proposed (the build was decided by the maintainer on gateway #642, 2026-11-29; the member, the order of the system calls, the verification and the reads before the drop chosen here)
date: 2026-11-29
deciders: maintainer
---

# A signer started as root drops to the engine user on every thread, keeping CAP_SETUID, CAP_SETGID and CAP_KILL alone

> **Summary.**
>
> - **Chosen:** a member of engine configuration version `53` (`dropRootVersion`), `engineUser`,
>   names the user a signer started as root runs as. At the start of `gateway serve --config`,
>   before any goroutine of the gateway's runs and before anything but the configuration is read,
>   the signer makes the drop on every OS thread, reads every thread's status back, and refuses to
>   start unless each is exactly as asked. Then the non-root checks (`engineRefusals`,
>   `capabilityRefusal`) run on the result unchanged.
> - **What it restores:** the start-time claim of the non-root layout, on hosts that strip file
>   capabilities from images. No more: a signer holding `CAP_SETUID` can still switch to any user.

## Context and problem statement

Some managed container platforms drop file capabilities from the images they run. On those
platforms the documented non-root layout cannot start: the signer runs as `engine` and holds
`CAP_SETUID`, `CAP_SETGID` and `CAP_KILL` as file capabilities on the gateway binary, and with no
file capabilities it holds none of them (`lacks CAP_KILL, CAP_SETGID, CAP_SETUID`). The only
layout that works there today is root with `rootSigner: "accepted"`. That gives up the signer's
own confinement: root reads every credentials file, and it holds whatever the platform gives
root.

## Decision drivers

- What the signer holds after the start is what the non-root layout holds, checked by the same
  code.
- Each step holds on every thread. Capability sets, securebits and the bounding set are
  per-thread, and the Go runtime has threads before `main` runs.
- A step that fails, or a result that is not exactly what was asked, stops the start before
  anything is written.
- The residual claim is stated as it is, in the code, the docs and the release note.

## Considered options

- **A. Drop in process, on every thread, with Go's all-threads system calls** (chosen).
- **B. Re-execute the binary with ambient capabilities.** Refused: `capabilityRefusal` refuses an
  ambient capability, since it survives the switch into an adapter and the exec.
- **C. A launcher that drops before it executes the gateway.** Refused: it is a second program in
  the image that runs as root, and the platform still strips the file capabilities the gateway
  would need after the exec.
- **D. Keep `rootSigner: "accepted"` as the only answer.** Refused by the maintainer's decision on
  #642.

## Decision outcome

Chosen option: A, because it leaves the signer with exactly the sets the non-root layout gives it,
it is verified by the kernel's own report of each thread, and the checks after it are the
existing ones, unchanged.

### 1. The configuration

`engineUser`, a string, from engine version `53`. A version below `53` refuses it by name. Its
value is a user name with no space, colon, slash or NUL, and never `root`. Beside `rootSigner` it
is refused: with `engineUser` a signer started as root does not run as root, so there is no root
signer to accept, and `rootSigner` is not needed. Without the member nothing changes: a root start
is refused unless `rootSigner` is `"accepted"`, as before.

The engine user resolved from the host's account files must not have uid `0`, group `0`, or group
`0` among its groups, and must not be the MCP server's user (`engine-mcp`, uid 65533). A platform's
user is refused after the drop by `engineRefusals`, as the signer's own user. The groups the signer
takes are the user's primary group and every group the account files list it in.

Started as another user than root, a signer whose configuration names `engineUser` must already be
that user (its euid is the user's uid). Nothing is switched, and the start is the non-root layout
as before. Started as any other user, it is refused.

### 2. Every thread

The drop is made by `syscall.AllThreadsSyscall` and by `syscall.Setgroups`, `Setresgid` and
`Setresuid`, which Go makes on every thread since Go 1.16. Each call runs on one thread first and,
where it succeeded, on every other thread. A thread on which it answers otherwise ends the process.
The steps, in the order the kernel admits them:

1. `prctl(PR_SET_KEEPCAPS, 1)`, so the permitted set survives the switch;
2. `prctl(PR_CAPBSET_DROP, c)` for every capability up to `/proc/sys/kernel/cap_last_cap` except
   the three, while root's `CAP_SETPCAP` is effective;
3. `setgroups`, `setresgid` and `setresuid` to the engine user, real, effective and saved;
4. `capset`: `CAP_SETPCAP` effective, the three and `CAP_SETPCAP` permitted, nothing inheritable,
   because step 5 needs `CAP_SETPCAP` in the effective set;
5. `prctl(PR_SET_SECUREBITS)` (section 3);
6. `capset`: the three effective and permitted, nothing inheritable;
7. `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)`.

`AllThreadsSyscall` refuses with `ENOTSUP` when cgo is linked. The drop then refuses, and says the
gateway is built with `CGO_ENABLED=0`. It is built that way by the image (the Dockerfile's
`ENV CGO_ENABLED=0`) and by the release (`.goreleaser.yml`'s gateway build).
`TestGatewayBuiltWithoutCgo` holds both to it.

### 3. The securebits

`SECBIT_NOROOT`, `SECBIT_NO_SETUID_FIXUP` and their locks, and `SECBIT_KEEP_CAPS` off with its lock
(`0x2f`). Under `NOROOT`, an exec by uid 0 gains no capabilities. Under `NO_SETUID_FIXUP`, a change
of uid adjusts no set. So a later switch to uid 0 regains nothing, and the keep-capabilities flag
that step 1 set is off for good. Once locked, no process descended from the signer can change
them.

### 4. The verification

After the drop the start reads `/proc/self/status` and every `/proc/self/task/<tid>/status`. It
holds each to exactly this: `Uid` and `Gid` the engine user's four times; `Groups` exactly the
user's groups, each once; `CapEff`, `CapPrm` and `CapBnd` exactly the three (`0xe0`); `CapInh` and
`CapAmb` zero. It also reads the securebits on every thread (`PR_GET_SECUREBITS`) and holds them to
`0x2f`. Any field that is missing, appears twice or is malformed is refused, never read as empty.
Then `engineRefusals`, with `capabilityRefusal`, runs on the dropped process unchanged.

### 5. Reads before the drop

The start reads one file as root: the configuration, bounded at 1 MiB as every reading of it is,
and parsed in full, to learn `engineUser`. It also looks the user up in the account files. Nothing
else is read before the drop: no seed, key, connection file, catalog, binding, credentials or
store. After the drop the start reads the configuration again, as the engine user, and goes on from
that reading alone. The second reading must name the same `engineUser`, or the start is refused as
a file that changed between the two reads. The configuration file must therefore be readable
by the engine user, and so must the directories on the way to it; one only root can read is
refused at the second reading, after the drop. So every file the start relies on is read under the
same checks, and with the same rights, as in the non-root layout.

### 6. What reports it

The start prints one line: `start: engineUser: dropped root to <user> (uid, gid, groups) on all
<n> threads, holding CAP_SETUID, CAP_SETGID and CAP_KILL alone …`. `/posture` and `gateway posture
--config` add `signer-root-drop`, `enforced`, where the drop was made and verified. `gateway posture
--config` run as root drops as `serve --config` does, so its report is of the signer serve would
run. The line names no account. A start that made no drop reports no such line.

### 7. The image

The default image does not change: it runs as `engine` with the three file capabilities. On a
platform that strips file capabilities, the operator runs it as uid 0 with `"engineUser":
"engine"` in the configuration. Root then needs `CAP_SETPCAP` beside the three for steps 2 and 5,
which Docker's default set includes. `docs/design/engine-image.md` says so, and
`scripts/checks/image-root-drop.sh` runs it in CI.

### 8. The claims

What this restores is the start-time claim of the non-root layout, and no more. A signer holding
`CAP_SETUID` can still switch to any user (engine.go's note on `engineRefusals`). That includes uid
0, which then owns root's files and reads whatever their owner bits allow, though it regains no
capability. A compromised signer is not held out of the credentials by this, as it is not in the
non-root layout either.

### 9. The tests

The parsing of a status file, each field missing, doubled or malformed; a refusal for each
verification condition; the securebits with each bit flipped; the member's version, value and
`rootSigner` refusals; the target's refusals; the non-root start's paths; a mutant per verification
condition, each caught. A real drop runs in a Linux test that is skipped unless euid is 0: a
re-executed copy of the test binary drops on a process with threads of its own, each thread reads
itself back, and a switch to uid 0 afterwards regains nothing. CI's image job runs
`image-root-drop`.

### Consequences

- Good, because a platform that strips file capabilities runs the signer with the non-root sets,
  verified on every thread.
- Good, because the checks after the drop are the ones the non-root layout already passes.
- Bad, because the start reads the configuration as root once, and then once more.
- Bad, because root must hold `CAP_SETPCAP` to drop. A platform that withholds it refuses the
  start, by the step that failed.
