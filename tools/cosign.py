#!/usr/bin/env python3
"""Check a Safe transaction before co-signing it: cosign.py <kms> <safe tx hash> [--rpc URL]

An app on an on-chain KMS boots with a compose hash only after the KMS's app owner, a multisig Safe, allows the
hash on the app's contract (its app ID). The deploy repository's CI proposes those transactions and signs first. This is the check
a second owner runs before adding their signature in Safe{Wallet}. It holds that the transaction:

    is a plain call (no delegatecall, no value, no gas refund) from the KMS's Safe to the contract of an app that
    a workload lists on that KMS, the contract's owner is that Safe, and the contract keeps compose hashes per app
    epoch (dstack's IAppEpochManagement, which every app the KMS creates now has);
    calls addComposeHashAtEpoch at the contract's current app epoch, for an app a workload lists, with a hash that
    the app has in a release accepted-releases.json holds, or removeComposeHashAtEpochs from epoch 0 to the current one, with a hash it holds
    in none (the KMS lets a request choose any epoch up to the current one, so a removal covers them all);
    changes something: the hash is not allowed at the current epoch (add), or is allowed at some epoch (remove);
    has the Safe transaction hash this tool computes, which is also what the Safe contract computes and what
    Safe{Wallet} shows the signer.

accepted-releases.json is read from this checkout, and must carry the signature of the accepted-releases workflow on
the main branch (`gh attestation verify`, which needs the GitHub CLI) and be the list main publishes now, so an
older signed list cannot stand in for it.

It prints the transaction hash to compare in Safe{Wallet}. It holds no key and signs nothing. Exits 1 on any
problem. Standard library only.
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KMS = json.loads((ROOT / "tools" / "kms.json").read_text())["kms"]
REPOSITORY = "Phala-Network/confidential-models"
LIST_SIGNER = f"https://github.com/{REPOSITORY}/.github/workflows/accepted-releases.yml@refs/heads/main"
PUBLISHED_LIST = f"https://raw.githubusercontent.com/{REPOSITORY}/main/accepted-releases.json"
# Where the Safe Transaction Service and a public RPC endpoint are, per chain. An RPC can be overridden with --rpc.
CHAINS = {
    8453: {"service": "https://api.safe.global/tx-service/base/api", "rpc": "https://mainnet.base.org"},
    1: {"service": "https://api.safe.global/tx-service/eth/api", "rpc": "https://ethereum-rpc.publicnode.com"},
}
ZERO_ADDRESS = "0x" + "00" * 20


class CheckError(Exception):
    pass


# Keccak-256 as Ethereum uses it (the original Keccak padding, not SHA3-256), so that this needs no package.
_ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
    0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROTATIONS = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_MASK = (1 << 64) - 1


def _rotate(value, shift):
    return ((value << shift) | (value >> (64 - shift))) & _MASK if shift else value


def _permute(lanes):
    for constant in _ROUND_CONSTANTS:
        columns = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        lanes = [[lanes[x][y] ^ columns[(x - 1) % 5] ^ _rotate(columns[(x + 1) % 5], 1) for y in range(5)]
                 for x in range(5)]
        moved = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                moved[y][(2 * x + 3 * y) % 5] = _rotate(lanes[x][y], _ROTATIONS[x][y])
        lanes = [[moved[x][y] ^ (~moved[(x + 1) % 5][y] & moved[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        lanes[0][0] ^= constant
    return lanes


def keccak256(data):
    rate = 136
    padded = bytearray(data) + b"\x01" + b"\x00" * ((-len(data) - 1) % rate)
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for index in range(rate // 8):
            lanes[index % 5][index // 5] ^= int.from_bytes(block[8 * index:8 * index + 8], "little")
        lanes = _permute(lanes)
    return b"".join(lanes[index % 5][index // 5].to_bytes(8, "little") for index in range(4))


def selector(signature):
    return "0x" + keccak256(signature.encode()).hex()[:8]


ADD = selector("addComposeHashAtEpoch(uint256,bytes32)")
REMOVE = selector("removeComposeHashAtEpochs(uint256,uint256,bytes32)")
EPOCH_MANAGEMENT = "8c0524c4"  # the ERC-165 interface ID of dstack's IAppEpochManagement


def decode(data):
    """(action, compose hash, epochs) of an add or remove call, or None for anything else."""
    data = (data or "").lower()
    words = [data[10 + 64 * i:10 + 64 * (i + 1)] for i in range((len(data) - 10) // 64)]
    if data[:10] == ADD and len(data) == 10 + 2 * 64:
        return "add", words[1], (int(words[0], 16),)
    if data[:10] == REMOVE and len(data) == 10 + 3 * 64:
        return "remove", words[2], (int(words[0], 16), int(words[1], 16))
    return None


def encode(action, compose_hash, epoch):
    """The call that adds a hash at the current epoch, or removes it from every epoch up to it."""
    if action == "add":
        return call_data("addComposeHashAtEpoch(uint256,bytes32)", epoch, compose_hash)
    return call_data("removeComposeHashAtEpochs(uint256,uint256,bytes32)", 0, epoch, compose_hash)
SAFE_TX_FIELDS = ("to", "value", "data", "operation", "safeTxGas", "baseGas", "gasPrice", "gasToken",
                  "refundReceiver", "nonce")
SAFE_TX_TYPE = ("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,"
                "uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")
DOMAIN_TYPE = "EIP712Domain(uint256 chainId,address verifyingContract)"


def word(value):
    """One ABI word: an int, an address or 32 bytes."""
    if isinstance(value, int):
        return value.to_bytes(32, "big")
    if isinstance(value, str):
        return bytes.fromhex(value.removeprefix("0x").rjust(64, "0"))
    if len(value) != 32:
        raise CheckError("not a 32-byte word")
    return value


def safe_tx_hash(chain_id, safe, tx):
    """The EIP-712 hash an owner signs: what Safe.getTransactionHash returns and Safe{Wallet} shows."""
    domain = keccak256(word(keccak256(DOMAIN_TYPE.encode())) + word(chain_id) + word(safe))
    values = []
    for field in SAFE_TX_FIELDS:
        value = tx[field]
        if field == "data":
            values.append(keccak256(bytes.fromhex((value or "0x").removeprefix("0x"))))
        elif field in ("to", "gasToken", "refundReceiver"):
            values.append(word(value))
        else:
            values.append(word(int(value)))
    struct = keccak256(word(keccak256(SAFE_TX_TYPE.encode())) + b"".join(values))
    return "0x" + keccak256(b"\x19\x01" + domain + struct).hex()


def call_data(signature, *words):
    return selector(signature) + b"".join(word(item) for item in words).hex()


def get_transaction_hash_call(tx):
    """Calldata for Safe.getTransactionHash with the transaction's fields."""
    data = bytes.fromhex((tx["data"] or "0x").removeprefix("0x"))
    head = [word(tx["to"]), word(int(tx["value"])), word(32 * 10), word(int(tx["operation"])),
            word(int(tx["safeTxGas"])), word(int(tx["baseGas"])), word(int(tx["gasPrice"])), word(tx["gasToken"]),
            word(tx["refundReceiver"]), word(int(tx["nonce"]))]
    tail = word(len(data)) + data + b"\x00" * (-len(data) % 32)
    signature = ("getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)")
    return selector(signature) + (b"".join(head) + tail).hex()


def find_app(kms_name, app):
    """(workload, app ID) of the app on `kms_name` whose contract is `app`, from this checkout's workloads; the
    workload is None when no workload lists the app (one whose CVMs are gone and that was dropped)."""
    app_id = app.lower().removeprefix("0x")
    found = []
    for path in sorted((ROOT / "workloads").glob("*/workload.json")):
        workload = json.loads(path.read_text())
        found += [(workload["workload"], entry["app_id"]) for entry in workload["apps"]
                  if entry["kms"] == kms_name and entry["app_id"] == app_id]
    if len(found) > 1:
        raise CheckError(f"{app} is the contract of {len(found)} apps on {kms_name} in workloads/, not one")
    return found[0] if found else (None, app_id)


def judge(kms_name, given_hash, tx, accepted, chain, locate=None):
    """Problems with signing `tx`, and a summary of what it does. `chain` holds what the RPC said."""
    kms = KMS.get(kms_name)
    if not kms or not kms["on_chain"]:
        raise CheckError(f"{kms_name} is not an on-chain KMS in tools/kms.json")
    if not kms["app_owner"]:
        raise CheckError(f"{kms_name} has no app owner in tools/kms.json")
    problems = []
    safe = kms["app_owner"]
    computed = safe_tx_hash(kms["chain_id"], safe, tx)
    if tx["safe"].lower() != safe.lower():
        problems.append(f"the transaction is for Safe {tx['safe']}, not {kms_name}'s app owner {safe}")
    if computed != given_hash.lower() or computed != tx["safeTxHash"].lower():
        problems.append(f"the fields hash to {computed}, not {given_hash}")
    if chain["contract_hash"] != computed:
        problems.append(f"the Safe contract computes {chain['contract_hash']} for these fields, not {computed}")
    if tx.get("isExecuted"):
        problems.append("the transaction is already executed")
    if int(tx["operation"]) != 0:
        problems.append("the transaction is a delegatecall, not a call")
    for field in ("value", "safeTxGas", "baseGas", "gasPrice"):
        if int(tx[field]) != 0:
            problems.append(f"{field} is {tx[field]}, not 0")
    for field in ("gasToken", "refundReceiver"):
        if tx[field].lower() != ZERO_ADDRESS:
            problems.append(f"{field} is {tx[field]}, not the zero address")
    decoded = decode(tx["data"])
    if decoded is None:
        problems.append("the data is not addComposeHashAtEpoch(uint256,bytes32) or "
                        "removeComposeHashAtEpochs(uint256,uint256,bytes32)")
        return problems, {"safe_tx_hash": computed}
    action, compose_hash, epochs = decoded
    workload, app_id = (locate or find_app)(kms_name, tx["to"])
    if chain["app_owner"].lower() != safe.lower():
        problems.append(f"the app contract's owner is {chain['app_owner']}, not {safe}")
    if not chain["epochs"]:
        problems.append("the app contract does not keep compose hashes per app epoch")
    current = chain["epoch"]
    if action == "add" and epochs != (current,):
        problems.append(f"the add is at app epoch {epochs[0]}, not the current {current}")
    if action == "remove" and epochs != (0, current):
        problems.append(f"the removal covers app epochs {epochs[0]} to {epochs[1]}, not 0 to the current {current}")
    # Every workload's releases: an app no workload lists may still be in a release the list holds.
    holding = [release["release"] for entry in accepted["workloads"].values() for release in entry["releases"]
               if {"kms": kms_name, "app_id": app_id, "compose_hash": compose_hash} in release["apps"]]
    if workload is None and action == "add":
        # A removal only takes a permission away, so one for an app no workload lists is checked like any other.
        # An addition gives one, and only to an app the public workloads name.
        problems.append(f"no workload lists app {app_id} on {kms_name}, so nothing may be added to it")
    elif action == "add" and not holding:
        problems.append(f"{compose_hash} is not app {app_id}'s hash on {kms_name} in any release of {workload} that "
                        f"accepted-releases.json (sequence {accepted['sequence']}) holds")
    if action == "remove" and holding:
        problems.append(f"{compose_hash} is app {app_id}'s hash on {kms_name} in {', '.join(holding)}, which "
                        f"accepted-releases.json (sequence {accepted['sequence']}) still holds")
    if action == "add" and chain["allowed"]:
        problems.append(f"{compose_hash} is already allowed at the current app epoch")
    elif action == "add" and chain.get("allowed_latest"):
        problems.append(f"{compose_hash} is already allowed at the latest block: an earlier proposal was executed and "
                        "waits for the KMS's block, so this one repeats it. Reject it instead of signing")
    if action == "remove" and not chain["allowed_anywhere"]:
        problems.append(f"{compose_hash} is allowed at no app epoch, so there is nothing to remove")
    elif action == "remove" and chain.get("removed_latest"):
        problems.append(f"{compose_hash} is already removed at the latest block: an earlier proposal was executed, so "
                        "this one repeats it. Reject it instead of signing")
    if int(tx["nonce"]) < chain["safe_nonce"]:
        problems.append(f"the Safe is at nonce {chain['safe_nonce']}, past this transaction's {tx['nonce']}")
    summary = {"action": action, "workload": workload, "kms": kms_name, "app_id": app_id, "app_epoch": current,
               "compose_hash": compose_hash,
               "releases": holding, "sequence": accepted["sequence"], "nonce": int(tx["nonce"]),
               "safe_nonce": chain["safe_nonce"], "safe_tx_hash": computed}
    return problems, summary


def http_json(url, payload=None):
    headers = {"Accept": "application/json", "User-Agent": "confidential-models-cosign/1"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if os.environ.get("SAFE_API_KEY") and "api.safe.global" in url:
        headers["Authorization"] = "Bearer " + os.environ["SAFE_API_KEY"]
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                                     headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except (urllib.error.URLError, ValueError) as error:
        raise CheckError(f"{url}: {error}") from None


def eth_call(rpc, to, data, block):
    answer = http_json(rpc, {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": to, "data": data}, block]})
    if "result" not in answer:
        raise CheckError(f"{rpc}: eth_call failed: {answer.get('error')}")
    return answer["result"].removeprefix("0x")


def app_state(rpc, app, block, compose_hashes):
    """What an app contract says, read at `block`: its owner, whether it keeps hashes per epoch, its current epoch,
    and per hash whether it is allowed at the current epoch and at any epoch."""
    def number(data):
        return int(eth_call(rpc, app, data, block) or "0", 16)

    epochs = number(selector("supportsInterface(bytes4)") + EPOCH_MANAGEMENT.ljust(64, "0")) == 1
    current = number(selector("currentAppEpoch()")) if epochs else 0
    allowed = {}
    for compose_hash in compose_hashes:
        rows = [number(call_data("allowedComposeHashesAtEpoch(uint256,bytes32)", epoch, compose_hash)) != 0
                for epoch in range(current + 1)] if epochs else [False]
        allowed[compose_hash] = (rows[-1], any(rows))
    return {"app_owner": "0x" + eth_call(rpc, app, selector("owner()"), block)[-40:], "epochs": epochs,
            "epoch": current, "allowed": allowed}


def chain_state(kms_name, tx, rpc):
    kms = KMS[kms_name]
    decoded = decode(tx["data"])
    compose_hash = decoded[1] if decoded else "00" * 32
    app = app_state(rpc, tx["to"], kms["block_tag"], [compose_hash])  # read where the KMS itself reads
    now, anywhere = app["allowed"][compose_hash]
    latest_now, latest_anywhere = app_state(rpc, tx["to"], "latest", [compose_hash])["allowed"][compose_hash]
    return {
        "contract_hash": "0x" + eth_call(rpc, kms["app_owner"], get_transaction_hash_call(tx), "latest")[-64:],
        "safe_nonce": int(eth_call(rpc, kms["app_owner"], selector("nonce()"), "latest") or "0", 16),
        "app_owner": app["app_owner"], "epochs": app["epochs"], "epoch": app["epoch"],
        "allowed": now, "allowed_anywhere": anywhere,
        "allowed_latest": latest_now, "removed_latest": anywhere and not latest_anywhere,
    }


def signed_list():
    """This checkout's accepted-releases.json, if it is the signed list main publishes now."""
    path = ROOT / "accepted-releases.json"
    done = subprocess.run(["gh", "attestation", "verify", str(path), "-R", REPOSITORY, "--cert-identity", LIST_SIGNER,
                           "--deny-self-hosted-runners"], capture_output=True, text=True)
    if done.returncode != 0:
        raise CheckError(f"accepted-releases.json carries no valid signature by {LIST_SIGNER}: {done.stderr.strip()}")
    local = json.loads(path.read_text())
    with urllib.request.urlopen(PUBLISHED_LIST, timeout=30) as response:
        published = json.loads(response.read())
    if published["sequence"] != local["sequence"]:
        raise CheckError(f"this checkout's list is sequence {local['sequence']}, main publishes {published['sequence']}: "
                         "update the checkout")
    return local


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("kms", help="an on-chain KMS in tools/kms.json, such as base")
    parser.add_argument("safe_tx_hash")
    parser.add_argument("--rpc", help="JSON-RPC endpoint of the KMS's chain")
    args = parser.parse_args(argv)
    try:
        kms = KMS.get(args.kms)
        if not kms or not kms["on_chain"]:
            raise CheckError(f"{args.kms} is not an on-chain KMS in tools/kms.json")
        chain = CHAINS[kms["chain_id"]]
        tx = http_json(f"{chain['service']}/v1/multisig-transactions/{args.safe_tx_hash}/")
        problems, summary = judge(args.kms, args.safe_tx_hash, tx, signed_list(),
                                  chain_state(args.kms, tx, args.rpc or chain["rpc"]))
    except CheckError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    for problem in problems:
        print(f"problem: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"OK to sign. Safe{{Wallet}} must show this transaction hash: {summary['safe_tx_hash']}")
    if summary["nonce"] > summary["safe_nonce"]:
        print(f"Transactions with nonce {summary['safe_nonce']} to {summary['nonce'] - 1} run first.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
