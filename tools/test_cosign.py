"""Offline checks of cosign.py. Run: python3 -m unittest discover -s tools"""
import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cosign

TESTDATA = Path(__file__).resolve().parent / "testdata"
# A real transaction of the model Safe on Base, as the service returns it. It calls an older app contract's
# addComposeHash; it is here for the transaction hash, which does not depend on the call.
EXECUTED = json.loads((TESTDATA / "safe_tx_base.json").read_text())["transaction"]
HASH = EXECUTED["data"][10:]
OTHER = "11" * 32


def pending(data=None, **changes):
    # A proposal to the base KMS's app owner, shaped like the real transaction above.
    fields = dict(safe=cosign.KMS["base"]["app_owner"], isExecuted=False, nonce=9,
                  data=data or cosign.encode("add", HASH, 0))
    tx = dict(EXECUTED, **{**fields, **changes})
    tx["safeTxHash"] = cosign.safe_tx_hash(8453, tx["safe"], tx)
    return tx


def chain(tx, allowed=False, owner=None, nonce=9, epoch=0, epochs=True, anywhere=None):
    return {"contract_hash": cosign.safe_tx_hash(8453, tx["safe"], tx), "safe_nonce": nonce,
            "app_owner": owner or cosign.KMS["base"]["app_owner"], "allowed": allowed,
            "allowed_anywhere": allowed if anywhere is None else anywhere, "epochs": epochs, "epoch": epoch}


APP_ID = EXECUTED["to"].lower().removeprefix("0x")
ACCEPTED = {"schema": "accepted-releases/v1", "sequence": 4, "workloads": {"demo": {
    "models": ["m"], "enforce": False, "releases": [{"release": "demo/2026-12-07", "apps": [
        {"kms": "base", "app_id": APP_ID, "compose_hash": HASH}]}]}}}


def locate(kms, app):
    assert kms == "base" and app.lower() == EXECUTED["to"].lower()
    return "demo", APP_ID


class Keccak(unittest.TestCase):
    def test_known_digests(self):
        self.assertEqual(cosign.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(cosign.keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")

    def test_the_selectors_dstack_and_safe_use(self):
        self.assertEqual(cosign.selector("addComposeHash(bytes32)"), "0xdfc77223")  # in EXECUTED
        self.assertEqual((cosign.ADD, cosign.REMOVE), ("0x81c0da5a", "0xfed3150c"))
        self.assertEqual(cosign.selector("owner()"), "0x8da5cb5b")
        self.assertEqual(cosign.selector("allowedComposeHashes(bytes32)"), "0x2f6622e5")
        self.assertEqual(cosign.selector("nonce()"), "0xaffed0e0")


class SafeTxHash(unittest.TestCase):
    def test_a_real_transaction(self):
        # The service's hash. The Base Safe contract's getTransactionHash gave the same value when this was written.
        self.assertEqual(cosign.safe_tx_hash(8453, EXECUTED["safe"], EXECUTED), EXECUTED["safeTxHash"])

    def test_every_field_and_the_chain_count(self):
        base = cosign.safe_tx_hash(8453, EXECUTED["safe"], EXECUTED)
        self.assertNotEqual(cosign.safe_tx_hash(1, EXECUTED["safe"], EXECUTED), base)
        for field, value in (("nonce", 6), ("operation", 1), ("value", "1"), ("data", EXECUTED["data"][:-2] + "00")):
            with self.subTest(field):
                self.assertNotEqual(cosign.safe_tx_hash(8453, EXECUTED["safe"], dict(EXECUTED, **{field: value})), base)

    def test_the_get_transaction_hash_calldata(self):
        data = cosign.get_transaction_hash_call(EXECUTED)
        self.assertTrue(data.startswith(cosign.selector(
            "getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)")))
        self.assertEqual(len(data), 2 + 8 + 64 * (10 + 1 + 2))  # ten head words, the length, 36 bytes in two words


class Calls(unittest.TestCase):
    def test_encode_and_decode(self):
        self.assertEqual(cosign.decode(cosign.encode("add", HASH, 3)), ("add", HASH, (3,)))
        self.assertEqual(cosign.decode(cosign.encode("remove", HASH, 3)), ("remove", HASH, (0, 3)))
        self.assertIsNone(cosign.decode(EXECUTED["data"]))  # the older contract's addComposeHash
        self.assertIsNone(cosign.decode(cosign.encode("add", HASH, 0) + "00"))


class Judge(unittest.TestCase):
    def problems(self, tx, accepted=ACCEPTED, **state):
        found, _ = cosign.judge("base", tx["safeTxHash"], tx, accepted, chain(tx, **state), locate)
        return found

    def test_an_add_of_an_accepted_hash_passes(self):
        tx = pending()
        found, summary = cosign.judge("base", tx["safeTxHash"], tx, ACCEPTED, chain(tx), locate)
        self.assertEqual(found, [])
        self.assertEqual((summary["action"], summary["kms"], summary["app_id"], summary["releases"]),
                         ("add", "base", APP_ID, ["demo/2026-12-07"]))

    def test_an_add_of_a_hash_the_list_does_not_hold(self):
        self.assertTrue(any(f"is not app {APP_ID}'s hash" in p for p in self.problems(pending(cosign.encode("add", OTHER, 0)))))

    def test_the_hash_must_be_this_apps_on_this_kms(self):
        # The same hash accepted for another app, or for this app ID on another KMS, does not let this app run it.
        for other in ({"kms": "base", "app_id": "22" * 20}, {"kms": "eth", "app_id": APP_ID}):
            accepted = copy.deepcopy(ACCEPTED)
            accepted["workloads"]["demo"]["releases"][0]["apps"] = [dict(other, compose_hash=HASH)]
            with self.subTest(other):
                self.assertTrue(any("is not app" in p for p in self.problems(pending(), accepted)))

    def test_an_app_no_workload_lists_may_only_lose_hashes(self):
        def unlisted(kms, app):
            return None, APP_ID
        add = pending()
        found, _ = cosign.judge("base", add["safeTxHash"], add, ACCEPTED, chain(add), unlisted)
        self.assertTrue(any("nothing may be added" in p for p in found))
        remove = pending(cosign.encode("remove", OTHER, 0))
        found, summary = cosign.judge("base", remove["safeTxHash"], remove, ACCEPTED, chain(remove, allowed=True), unlisted)
        self.assertEqual(found, [])
        self.assertIsNone(summary["workload"])
        # A hash a release on the list still holds for it is not removed, listed or not.
        held = pending(cosign.encode("remove", HASH, 0))
        found, _ = cosign.judge("base", held["safeTxHash"], held, ACCEPTED, chain(held, allowed=True), unlisted)
        self.assertTrue(any("still holds" in p for p in found))

    def test_find_app_reads_the_workloads(self):
        self.assertEqual(cosign.find_app("fast-eth", "0x5A0A757A3CB10F152D837DF6E3E559E7CCB7CE67"),
                         ("all-minilm-l6-v2", "5a0a757a3cb10f152d837df6e3e559e7ccb7ce67"))
        self.assertEqual(cosign.find_app("eth", "0x5a0a757a3cb10f152d837df6e3e559e7ccb7ce67"),
                         (None, "5a0a757a3cb10f152d837df6e3e559e7ccb7ce67"))

    def test_a_remove_needs_the_hash_out_of_the_list_and_still_allowed(self):
        remove = cosign.encode("remove", HASH, 0)
        self.assertTrue(any("still holds" in p for p in self.problems(pending(remove), allowed=True)))
        self.assertEqual(self.problems(pending(cosign.encode("remove", OTHER, 0)), allowed=True), [])
        self.assertTrue(any("nothing to remove" in p for p in self.problems(pending(cosign.encode("remove", OTHER, 0)))))

    def test_epochs(self):
        # At epoch 2 an add must be at 2, a removal must cover 0 to 2.
        self.assertEqual(self.problems(pending(cosign.encode("add", HASH, 2)), epoch=2), [])
        self.assertTrue(any("not the current 2" in p for p in self.problems(pending(cosign.encode("add", HASH, 1)), epoch=2)))
        self.assertTrue(any("not 0 to the current 2" in p
                            for p in self.problems(pending(cosign.encode("remove", OTHER, 1)), epoch=2, anywhere=True)))
        self.assertEqual(self.problems(pending(cosign.encode("remove", OTHER, 2)), epoch=2, anywhere=True), [])
        # Allowed only at an older epoch still counts for removal.
        self.assertEqual(self.problems(pending(cosign.encode("remove", OTHER, 0)), anywhere=True), [])
        self.assertTrue(any("per app epoch" in p for p in self.problems(pending(), epochs=False)))

    def test_an_add_of_a_hash_already_allowed(self):
        self.assertTrue(any("already allowed" in p for p in self.problems(pending(), allowed=True)))

    def test_a_repeat_of_a_change_executed_but_not_yet_at_the_kms_block(self):
        tx = pending()
        found, _ = cosign.judge("base", tx["safeTxHash"], tx, ACCEPTED, dict(chain(tx), allowed_latest=True), locate)
        self.assertTrue(any("latest block" in p for p in found))
        tx = pending(cosign.encode("remove", OTHER, 0))
        found, _ = cosign.judge("base", tx["safeTxHash"], tx, ACCEPTED,
                                dict(chain(tx, allowed=True), removed_latest=True), locate)
        self.assertTrue(any("already removed at the latest block" in p for p in found))

    def test_shapes_that_must_not_be_signed(self):
        cases = {"delegatecall": dict(operation=1), "value": dict(value="1"), "gasPrice": dict(gasPrice="5"),
                 "refundReceiver": dict(refundReceiver="0x" + "22" * 20)}
        for text, changes in cases.items():
            with self.subTest(text):
                self.assertTrue(any(text in p for p in self.problems(pending(**changes))))
        self.assertTrue(any("not addComposeHashAtEpoch" in p for p in self.problems(pending(cosign.selector("transferOwnership(address)") + "00" * 32))))
        self.assertTrue(any("not addComposeHashAtEpoch" in p for p in self.problems(pending(EXECUTED["data"]))))

    def test_another_safe_owner_or_a_stale_nonce(self):
        self.assertTrue(any("app contract's owner" in p for p in self.problems(pending(), owner="0x" + "33" * 20)))
        self.assertTrue(any("past this transaction" in p for p in self.problems(pending(), nonce=10)))
        tx = pending(safe="0x" + "44" * 20)
        self.assertTrue(any("not base's app owner" in p for p in self.problems(tx)))

    def test_a_hash_that_does_not_match_the_fields(self):
        tx = pending()
        found, _ = cosign.judge("base", "0x" + "55" * 32, tx, ACCEPTED, chain(tx), locate)
        self.assertTrue(any("hash to" in p for p in found))
        found, _ = cosign.judge("base", tx["safeTxHash"], tx, ACCEPTED, dict(chain(tx), contract_hash="0x" + "66" * 32), locate)
        self.assertTrue(any("Safe contract computes" in p for p in found))

    def test_only_an_on_chain_kms_with_an_owner(self):
        tx = pending()
        for kms in ("phala", "eth", "nope"):
            with self.subTest(kms), self.assertRaises(cosign.CheckError):
                cosign.judge(kms, tx["safeTxHash"], tx, ACCEPTED, chain(tx), locate)


if __name__ == "__main__":
    unittest.main()
