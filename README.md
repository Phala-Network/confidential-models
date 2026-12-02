# confidential-models

The deployment configuration of the models Phala serves from confidential VMs (dstack CVMs on Intel TDX with
NVIDIA confidential GPUs), kept so that anyone can check a running CVM against it.

Each CVM runs one Docker Compose file. dstack measures that file, together with a few settings, into the TDX
quote as the **compose hash**. This repository holds the source of those files and a renderer that reproduces
every compose hash from a checkout.

| Path | Contents |
| --- | --- |
| `workloads/<workload>/docker-compose.template.yaml` | What every CVM of the workload runs: image digests, model revisions, launch arguments. |
| `workloads/<workload>/workload.json` | The settings dstack measures with the compose, the OS image, the models served, and the CVMs. |
| `workloads/<workload>/accepted-releases.json` | The releases of the workload that are accepted now. |
| `models.json` | Model ID to workload. |
| `pre-launch/` | The Phala Cloud pre-launch scripts the workloads pin, by version. |
| `tools/render.py` | Renders each CVM's compose and app-compose, and computes the compose hash. |
| `tools/provenance.py` | Verifies the build attestations of the images that have one. |
| `tools/policy.json` | What the checks allow: image repositories and the provenance each must carry, environment variable names, required settings. |

A **workload** is one compose template. It can serve several models and run on several CVMs. Each CVM has its own
name, UUID, domains and compose hash. Single-origin workloads can render the sole domain with `@DOMAIN@` and a
collector username with `@LOKI_SOURCE_ID@` from `cvms[].loki_source_id`. The collector password stays in the sealed env.

For an app deployed with `--no-pre-launch-script`, set `pre_launch_script.file` to `pre-launch/disabled` and its
`sha256` to `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. This pins the empty input.
Rendering verifies its zero bytes. Phala Cloud omits the field from the canonical app-compose in this case.

## Reproduce a compose hash

Python 3.9 or later, no packages:

```sh
python3 tools/render.py hash qwen3-8-27b
python3 tools/render.py render qwen3-8-27b --out rendered   # the files themselves
```

`rendered/<workload>/app-compose.<cvm>.json` is the exact document dstack hashes; `sha256sum` of it is the
compose hash.

## Releases

A release is a tag `<workload>/<YYYY-MM-DD>[-N]` with these assets:

- `measurements.json`: every CVM's compose hash, the image digests, the model revisions, the OS image and the KMS key;
- `app-compose.<cvm>.json` and `docker-compose.<cvm>.yaml` for each CVM.

`release.yml` is started by hand on `main`; it tags the commit and starts `release-publish.yml` on the tag, which
renders, signs the assets with its own identity (`release-publish.yml@refs/tags/<tag>`) and publishes. Publishing a
release deploys nothing.

A signature shows that a release was published. Whether it still stands is in
`workloads/<workload>/accepted-releases.json`: adding a tag accepts a release, removing one revokes it, and its
`version` goes up by one on every change so an older list cannot be passed off as current. The list is signed on
`main` by `accepted-releases.yml`.

```sh
gh attestation verify measurements.json -R Phala-Network/confidential-models \
  --cert-identity-regex '^https://github.com/Phala-Network/confidential-models/\.github/workflows/release-publish\.yml@refs/tags/qwen3-8-27b/' \
  --deny-self-hosted-runners
```

A release whose title ends in "(unsigned)" was published before this repository was public, when signing was
unavailable. It carries no attestation and is not in any accepted list.

## Check a running CVM

The gateway at `inference.phala.com` verifies each CVM's TDX quote before it forwards a request and publishes what it
verified. After verifying the gateway's own attestation (`/v1/aci/attestation`), read

```sh
curl -s https://inference.phala.com/v1/aci/sessions
```

and compare the `compose_hash` of a session whose `endpoint` is one of the workload's domains with the hash this
repository renders for that CVM.

## What the checks enforce

`python3 tools/render.py check <workload>` and the tests in `tools/test_render.py` run on every pull request:

- every image is pinned by `sha256` digest and comes from a repository in `tools/policy.json`;
- an image whose repository must carry a build attestation (`provenance.required` in `tools/policy.json`) has a
  verified one from the named repository and workflow, built on a GitHub-hosted runner;
- every model revision is a full 40-hex commit;
- a CVM's `allowed_envs` holds no name that grants access (such as SSH keys) and none the compose never reads;
- secure time is on, logs are not public, attestation data is public, and the pre-launch script is pinned by hash;
- the app-compose bytes match Phala Cloud's own test vectors, and every CVM renders to the hash recorded in
  `tools/testdata/expected_compose_hashes.json`, so a hash never changes without the new value being written down.

A pull request's summary lists the compose hash of every CVM before and after the change.

## Limits

- Sealed environment variables are not measured. Only their names are (`allowed_envs`).
- Model weights are pinned by Hugging Face revision in the measured compose; they are not hash-verified by the
  platform. Where a workload verifies file hashes itself, the hashes are in its compose.
- Every image is pinned by digest, which fixes which image runs but not what it was built from. A release's
  `measurements.json` records, per image, the repository, workflow, ref and commit of a verified build
  attestation, or `null`. Today only `dstack-ingress` has one; the images Phala builds (`sglang`,
  `phala-inference-guard`, `cvm-log-collector`) are pushed by hand and carry none yet, and `haproxy` and `alloy`
  are upstream images whose own attestations are not checked here.
