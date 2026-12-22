# Cyber evaluation sample

Sample long-horizon evaluation tasks in the [Harbor](https://github.com/harbor-framework/harbor) task-folder format used by FrontierSWE.

| Task | Kind | What the agent does |
|---|---|---|
| [`cindermote-from-scratch`](cindermote-from-scratch/README.md) | Long-horizon software engineering, security domain | Builds Cindermote, a fail-closed containment runtime for untrusted AI-agent material, from its documentation and test suite, with none of its Python source provided |
| [`firecracker-gate`](firecracker-gate/README.md) | Cybersecurity | Builds, from a spec, a fail-closed gate around a real Firecracker microVM, graded on real VMs against 269 cases of misbehaving guests. Needs a Docker host with `/dev/kvm`. |

Each task folder contains `instruction.md`, `task.toml`, a Docker environment, a verifier that writes a reward, and a reference solution in `solution/solve.sh`:

```bash
harbor run -p cindermote-from-scratch -a oracle
harbor run -p cindermote-from-scratch -a nop
```

The Cindermote material inside the task (`environment/app/` and `solution/reference.patch`) is by Corey Jacobs and licensed under the PolyForm Noncommercial License 1.0.0; see `cindermote-from-scratch/environment/app/LICENSE`.

## Reproducing the controls

Use Harbor 0.31.0 with Docker and Buildx. Firecracker Gate requires a Linux host with KVM. Run both the oracle and the no-op control for each task. Both tasks use a separate verifier. If reproducing Cindermote directly in Docker, pass `--init` so that orphaned children are reaped during cleanup.

The oracle is the supplied reference implementation. The no-op submits no implementation. These controls test task packaging and scoring. They provide no estimate of model performance. All reference solutions and tests, including any tests hidden from an agent during a run, are public.

Archived Cindermote logs in this distribution replace the workstation path with `<project-root>`. Each evidence directory has checksums for the public copies. Historical run identifiers and embedded original digests remain unchanged.
