# confidential-models

The deployment configuration of the models Phala serves from confidential VMs (dstack CVMs on Intel TDX with
NVIDIA confidential GPUs), kept so that anyone can check a running CVM against it.

Each CVM runs one Docker Compose file. dstack measures that file, together with a few settings, into the TDX
quote as the **compose hash**. This repository holds the source of those files and a renderer that reproduces
every compose hash from a checkout.

| Path | Contents |
| --- | --- |
| `workloads/<workload>/docker-compose.template.yaml` | What every CVM of the workload runs: image digests, model revisions, launch arguments. |
| `workloads/<workload>/workload.json` | The settings dstack measures with the compose, the OS image, the models served, the apps, and, where declared, the weight sets: Hugging Face repository, commit and manifest. |
| `workloads/<workload>/weights/<set>.sha256` | A weight set's manifest: `sha256sum` lines of the files its engine loads. |
| `accepted-releases.json` | The releases that are accepted now, per workload, with the compose hash of each app. |
| `models.json` | Model ID to the workloads that serve it, sorted by name. A model can be served by several workloads, for example one per GPU type. |
| `pre-launch/` | The Phala Cloud pre-launch scripts the workloads pin, by version. |
| `tools/render.py` | Renders each app's compose and app-compose, and computes the compose hash. |
| `tools/weights.py` | Builds a weight manifest from Hugging Face, and checks a workload's manifests against it. |
| `tools/check-weights.sh`, `tools/prepare-weights.sh` | Run in the CVM: check a Hugging Face cache snapshot against its manifest; build that snapshot, reusing blobs already in the cache and downloading the rest, each checked. |
| `tools/provenance.py` | Verifies the build attestations of the images that have one. |
| `tools/policy.json` | What the checks allow: image repositories and the provenance each must carry, environment variable names, required settings. |
| `tools/cosign.py` | The check a Safe owner runs before co-signing a compose hash proposal. |
| `tools/kms.json` | The key management services an app can name: Phala's off-chain KMS, and the on-chain ones with their chain, KMS contract and the owner that approves compose hashes. |

A **workload** is one compose template. It can serve several models and run as several **apps**. An app is a
dstack app: it is named by its KMS and its app ID (40 lowercase hex characters), and its CVMs run one compose with
one compose hash. In `workload.json`:

- `app_compose` holds the app-compose fields every app shares, under the names dstack gives them;
- `apps` lists the apps, each with `app_id`, `kms`, `domains` and, if its template needs it, `gateway_domain`. An
  app's own `app_compose` replaces single fields of the shared one, such as `port_policy`;
- `served_models`, in a workload that declares `weights`, is keyed by the model name a request to the CVM uses. Each
  entry names the weight set of the base model (`base`) and, if that name selects a LoRA adapter (in SGLang,
  `<model>:<adapter>`), the adapter's set (`adapter`). Speculative-decoding draft models are part of the engine
  configuration and are not listed;
- the renderer sets `docker_compose_file`, `pre_launch_script`, `key_provider` and `key_provider_id`; workload.json
  never holds them, and unknown keys are refused.

The template's placeholders include `@DOMAIN@` (the app's one domain), `@DOMAIN(LABEL)@` (the unique domain
with first DNS label `LABEL`), `@GATEWAY_DOMAIN@` and `@CONFIG_SHA256(NAME)@`. Apps using `@REGION@` set
`region` to their CVM location (lowercase letters followed by digits, e.g. `usw27`). Apps using `@LOKI_SOURCE_ID@` or
`@LOKI_CVM_NAME@` set their own `loki`
object with `source_id` and `cvm_name`. Each source ID is dedicated to one app. Log write passwords
stay in the sealed environment. Each app has its own compose hash.

DeepSeek 1214 uses the unified DeepSeek and Kimi SGLang v1.0.1 image with breakable prefill graphs up to
8192 tokens and bounded decoder SWA replay off by default. Send client media as HTTPS or data URLs.
The engine rejects local paths and file URLs.
Prometheus metrics remain enabled with per-request timing logs disabled.

For a canary release, set the top-level `ds_fast_profile` object in `workload.json` with a `name` and an
`apps` list of target app IDs. The profile sets one ceiling and replay mode for the entire target group.
The fast-32k profile raises only the capture ceiling. Only max-replay enables replay.
Other apps render the default composition. Verify free GPU memory
after capture and a full chunk under load, and qualify approximate replay against full prefill.

The `max` profile adds three opt-in groups to `fast-32k` for usw17 b and usw16. Use the b-only
`transfers`, `decode` and `prefill` profiles to exercise one group at a time. These enable pipelined
Engram and input transfers, DSPARK decode optimizations, and prefill index reuse and captured
source projections respectively. Attention stays eager in every prefill graph. The default
profile keeps all three groups off, including combined index reuse and single candidate build.

The `max-replay` profile changes only the bounded replay flag from `max`. Keep scheduler shared-memory
sync, blockwise rejection and the four greedy-only decode paths disabled in every profile. Keep bounded
replay off for this release. Qualify it separately on a test CVM using two max controls and one
max-replay collection. Keep the native generation and tokenization endpoints private.

The diagnostic profile `timing-max` adds prefill graph timing to `max` on usw17 b only. Keep
routes 454 and 455 inactive throughout the diagnostic. Restore a serving profile and verify timing is
off before admitting user traffic. All serving and recovery profiles explicitly disable timing.

An app can list `disabled_optimizations` in its workload
entry. Use `prefill_graph` for eager prefill, `dual_graph` for single-graph LoRA and `lora_v2` to restore
legacy Triton (also disables dual graphs). Disable `fp8_small_m_w8a16` to keep the W8A8 backend for
small batches. The other `@DS_SWITCH(NAME)@` settings are `mhc_mix`, `early_pdl`,
`async_readback`, `skip_prefilled_inputs`, `engram_cache`, `engram_native_staging` and `parallel_prefault`.
Recovery apps use the default ceiling with replay off and must be outside the fast target group.
Rank consensus stays enabled.
Each selection is part of the measured Compose file. Publish and accept recovery releases before rollout.

## Key management

Each app in `workload.json` names its KMS (`kms`), one of `tools/kms.json`. The KMS gives the app's CVMs their keys,
and with them their disk encryption and TLS key, only if the compose hash is acceptable to it:

- **On-chain KMS** (`base`, `eth`, `fast-eth`). The app ID is a `DstackApp` contract on that chain. The KMS
  releases keys only for a compose hash the contract allows, and only the contract's owner can allow one. The
  owner is the `app_owner` in `tools/kms.json`, a multisig Safe. Anyone can read the allowed hashes and the owner
  from the chain. The KMS reads the chain at the block tag listed (`finalized`, or `latest` for `fast-eth`). The
  rendered app-compose names the KMS (`key_provider`, `key_provider_id`), and the app runs no pre-launch script.
- **Phala KMS** (`phala`), off-chain. It gives keys to any CVM of the app; which compose runs is up to whoever
  deploys it. These apps run the workload's pinned pre-launch script. The v3 app-compose also names the
  Phala KMS (`key_provider`, `key_provider_id`). Apps are moving from it to an on-chain KMS.

Changing an app's KMS is a new app with a new app ID. During a move a workload lists the old app and the new one,
and a release covers both.

### Co-signing a compose hash

The app owner is a 2-of-3 Safe. For each app on an on-chain KMS, the deploy repository's CI keeps the allowed
hashes equal to that app's hashes in `accepted-releases.json`: it proposes adding a hash the list holds and
removing one it no longer holds, and signs first. App contracts keep hashes per app epoch (dstack's
`IAppEpochManagement`): an addition is at the current epoch, a removal covers every epoch up to it. A second owner checks the proposal with
a clean checkout of `main` and signs in Safe{Wallet} only if the check passes and Safe{Wallet} shows the same
transaction hash:

```sh
python3 tools/cosign.py base <safe transaction hash>
```

`tools/cosign.py` verifies the signature of `accepted-releases.json` and that it is the list `main` publishes now,
finds the app whose contract the transaction calls, and checks that the call adds a hash the list holds for that
app on that KMS, or removes one it does not. An app no workload lists any more (its CVMs are gone) can only have
hashes removed; that it is a plain call with no value or gas refund; that the contract belongs to
the Safe; that it changes the allowed set; and that the Safe contract computes the same transaction hash. It needs
the GitHub CLI and Python 3.9, and holds no key.

## Reproduce a compose hash

Python 3.9 or later, no packages:

```sh
python3 tools/render.py hash all-minilm-l6-v2
python3 tools/render.py render all-minilm-l6-v2 --out rendered   # the files themselves
```

`rendered/<workload>/app-compose.<app_id>.json` is the exact document dstack hashes; `sha256sum` of it is the
compose hash.

## Releases

A release is a tag `<workload>/<YYYY-MM-DD>[-N]` with these assets:

- `measurements.json` (`workload-measurements/v1`): every app's compose hash, the image digests, the OS image,
  each app's KMS, and either `weights` (per set: `repository`, `revision`, `manifest`, the name of the manifest
  asset, and `manifest_sha256`, the SHA-256 of that asset's bytes) and `served_models` for a workload that declares
  its weights, or `model_revisions` (the bare revisions its template pins) for one that does not;
- `app-compose.<app_id>.json` and `docker-compose.<app_id>.yaml` for each app;
- `weights.<set>.sha256` for each declared weight set. Before signing, the release workflow checks that each
  equals the manifest embedded in every app-compose and has the SHA-256 `measurements.json` states.

`manifest_sha256` names a weight set's files; `compose_hash` names a whole app-compose, which embeds the manifest.

`release.yml` is started by hand on `main`; it tags the commit and starts `release-publish.yml` on the tag, which
renders, signs the assets with its own identity (`release-publish.yml@refs/tags/<tag>`) and publishes. Publishing a
release deploys nothing.

A signature shows that a release was published. Whether it still stands is in `accepted-releases.json`: adding a
release accepts it, removing one revokes it. The file (`accepted-releases/v1`) carries each accepted release's apps
as `{kms, app_id, compose_hash}`, sorted by KMS and app ID, which must be the ones the tagged source renders, and a `sequence` that goes up by one on every change so an older list cannot be
passed off as current. `enforce` says, per workload, whether a gateway may refuse a CVM that runs anything else; it
is turned on once every app of the workload runs an accepted release. The file is signed on `main` by
`accepted-releases.yml`.

`models` holds every name a gateway serves the workload under, aliases such as `-latest` names included: a gateway
looks up the name the client sent, and a name the list does not hold is not held to the releases. Add a new alias
here before it is served, and when an alias moves to another workload, list it under both until the move is done.

To accept a release, add the output of `python3 tools/accepted.py hashes <tag>` under its workload and raise
`sequence` by one. Accept the new release first, deploy it, and only then remove the one it replaces: a CVM that
still runs a revoked release is refused where `enforce` is on.

```sh
gh attestation verify measurements.json -R Phala-Network/confidential-models \
  --cert-identity-regex '^https://github.com/Phala-Network/confidential-models/\.github/workflows/release-publish\.yml@refs/tags/all-minilm-l6-v2/' \
  --deny-self-hosted-runners
```

## Check a running CVM

The gateway at `inference.phala.com` verifies each CVM's TDX quote before it forwards a request and publishes what it
verified. After verifying the gateway's own attestation (`/v1/aci/attestation`), read

```sh
curl -s https://inference.phala.com/v1/aci/sessions
```

and compare the `compose_hash` of a session whose `endpoint` is one of the workload's domains with the hash this
repository renders for that app.

## What the checks enforce

`python3 tools/render.py check <workload>` and the tests in `tools/test_render.py` run on every pull request:

- every image is pinned by `sha256` digest and comes from a repository in `tools/policy.json`;
- every image we or dstack build carries a verified build attestation from the repository (matched by name and by number) and workflow that
  `tools/policy.json` names, made on a GitHub-hosted runner at a tag; other third-party images are digest pins only;
- every model revision is a full 40-hex commit;
- a workload that declares weights pins them only through `@WEIGHTS…@` placeholders, with no `revision:` lines; each
  manifest line is `<64 hex>  <relative path>` without whitespace or `.` or `..` components; the files live in a
  Hugging Face cache on the persistent disk (`/var/volatile/dstack/persistent/.cache/huggingface/hub`), which only
  `prepare-weights-<set>` mounts writable, and which a service that writes a directory above it must cover with a
  read-only mount; and every service that loads a set mounts the cache read-only at `/hub`, sets `HF_HUB_OFFLINE`,
  and runs `sh /etc/weights/check.sh … && exec …` in its entrypoint, so the check runs on every start. The check
  accepts a snapshot only if it holds exactly the listed paths, each a link into that model's `blobs/`, with the
  listed SHA-256, and `refs/<revision>` names that revision (an engine given the repository and revision follows
  the ref to pick the snapshot, so it reads the one checked);
- a declared manifest equals what Hugging Face holds at that commit (`tools/weights.py check`, in CI when a manifest,
  a `workload.json` or the tool changes);
- an app's `allowed_envs` holds no name that grants access (such as SSH keys) and none the compose never reads;
- secure time is on, logs are not public, attestation data is public, and a pre-launch script, if a workload uses
  one, is pinned by hash;
- an app on an on-chain KMS has an `app_owner` to approve its hashes, runs no pre-launch script, and its compose
  reads no variable outside its `allowed_envs`;
- the app-compose bytes match Phala Cloud's own test vectors, and every app renders to the hash recorded in
  `tools/testdata/expected_compose_hashes.json`, so a hash never changes without the new value being written down.

A pull request's summary lists the compose hash of every app before and after the change.

### Starting with a weight cache

Prepare checks the snapshot's file list, links and revision ref. It reuses existing blobs and checks each download's
SHA-256 before publishing it. Each download retries curl errors up to 30 times with a five-second delay.
An attempt times out if connecting takes over 30 seconds or throughput stays below 1 MiB/s for 120 seconds.
With a complete cache, only the engine entrypoint reads all the files for SHA-256
verification. This happens on every engine start, before it loads any weights.

On an existing DeepSeek disk, prepare also imports links to Dstack's shared blob store into the model's own cache.
It uses hard links to the existing files, then the engine checks them with the same SHA-256 manifests.

If a cached file has the right path but the wrong content, the entrypoint reports a checksum failure and stops.
Rerunning prepare on the same disk keeps that file. To recover without guest access, provision a replacement CVM
with a fresh persistent disk on an authorized device using the app's accepted release. It downloads the complete
weight set. Verify the replacement's attested compose hash and a successful inference request before routing traffic
to it. Allow capacity for the replacement and time for the full download.

## Limits

- Sealed environment variables are not measured. Only their names are (`allowed_envs`).
- For a workload that declares its weights, the serving container checks every listed file's SHA-256 on every
  start, and loads that snapshot of the cache, offline. The content of a revision is as Hugging Face holds it. A privileged
  container is not bound by the read-only mount, and what an earlier release of the same app left on its
  persistent disk is trusted.
- `served_models` is as declared: the checks confirm only that it names declared weight sets.
- A workload that does not declare its weights pins them by Hugging Face revision only; where its compose verifies
  file hashes itself, the hashes are in its compose.
- Every image is pinned by digest, which fixes which image runs but not what it was built from. A release's
  `measurements.json` records, per image, the repository, workflow, ref and commit of a verified build
  attestation, or `null`. Today only `dstack-ingress` has one; the images Phala builds (`sglang`,
  `phala-inference-guard`, `cvm-log-collector`) are pushed by hand and carry none yet, and `haproxy` and `alloy`
  are upstream images whose own attestations are not checked here.
