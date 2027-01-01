package org.coldbtc.signer

import org.coldbtc.signer.btc.Script
import org.coldbtc.signer.btc.Tx
import org.coldbtc.signer.crypto.Bip32
import org.coldbtc.signer.crypto.DerivationPath
import org.coldbtc.signer.crypto.Secp256k1
import org.coldbtc.signer.crypto.hexToBytes
import org.coldbtc.signer.crypto.toHex
import org.coldbtc.signer.ur.BtcUr
import org.coldbtc.signer.vault.BtcKeys
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Published vectors: BIP32, BIP84, BIP143, BIP173/350, and Keystone's own BlueWallet export. */
class BitcoinTest {
    private fun address(script: String) = (Script.parse(script.hexToBytes()) as Script.Pay).address

    @Test fun bip32Vector1() {
        val seed = "000102030405060708090a0b0c0d0e0f".hexToBytes()
        assertEquals("3442193e", Bip32.masterFingerprint(seed).toHex())
        val leaf = Bip32.derive(seed, DerivationPath.parse("m/0'/1/2'/2/1000000000"))
        assertEquals("471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8", leaf.key.toHex())
        val p = Bip32.publicNode(Bip32.derive(seed, DerivationPath.parse("m/0'/1/2'")))
        assertEquals(Secp256k1.publicKey(leaf.key).toHex(), Bip32.publicChild(Bip32.publicChild(p, 2), 1000000000).key.toHex())
    }

    @Test fun bip84() {
        assertEquals("73c5da0a", MFP.toHex())
        assertEquals("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs", KEYS.zpub)
        assertEquals("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", KEYS.account(false, 0).address)
        assertEquals("bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g", KEYS.account(false, 1).address)
        assertEquals("bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el", KEYS.account(true, 0).address)
        assertEquals("m/84'/0'/0'/1/0", KEYS.account(true, 0).path.toString())
        assertEquals(KEYS.serialize(), BtcKeys.deserialize(KEYS.serialize()).serialize())
        // Public derivation agrees with private derivation.
        val n = Bip32.derive(SEED, DerivationPath.parse("m/84'/0'/0'/1/42"))
        assertEquals(Secp256k1.publicKey(n.key).toHex(), KEYS.account(true, 42).publicKey.toHex())
    }

    @Test fun addresses() {
        assertEquals("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", address("0014751e76e8199196d454941c45d1b3a323f1433bd6"))
        assertEquals("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", address("00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"))
        assertEquals("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", address("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
        assertEquals("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", address("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac"))
        assertEquals("3P14159f73E4gFr7JterCCQh9QjiTjiZrG", address("a914e9c3dd0c07aac76179ebc76a6c78d4d67c6c160a87"))
        // Not standard: bare public key, future witness version, truncated.
        for (s in listOf("51024e73", "5220" + "11".repeat(32), "0014751e", "", "21" + "02".repeat(33) + "ac")) assertNull(s, Script.parse(s.hexToBytes()))
    }

    /** BIP143, native P2WPKH example: second input, 6 BTC. */
    @Test fun bip143() {
        val raw = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000".hexToBytes()
        val tx = Tx.parse(raw, allowWitness = false)
        assertEquals(raw.toHex(), tx.serializeBase().toHex())
        val hash = tx.p2wpkhSigHash(1, "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1".hexToBytes(), 600_000_000)
        assertEquals("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670", hash.toHex())
        val key = "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9".hexToBytes()
        assertEquals("304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee",
            Secp256k1.sign(key, hash).der().toHex())
    }

    /** The wpkh output of KeystoneHQ/keystone3-firmware blue_wallet.rs test_generate_crypto_account (same mnemonic). */
    @Test fun accountMatchesKeystoneExport() {
        val expected = "a2011a73c5da0a0281" + "d90194d9012fa702f403582102707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b0458204a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc05d90131a20100020006d90130a301861854f500f500f5021a73c5da0a030307d90130a2018400f480f40300081a7ef32bdb"
        assertEquals(expected, KEYS.accountUr(MFP).toHex())
    }

    @Test fun derIsStrictAndLowS() = repeat(200) { i ->
        val key = ByteArray(32) { 0x46 }
        val h = org.coldbtc.signer.btc.sha256(byteArrayOf(i.toByte()))
        val sig = Secp256k1.sign(key, h)
        assertTrue(sig.s <= Secp256k1.n.shiftRight(1) && Secp256k1.verify(Secp256k1.publicKey(key), h, sig))
        val d = sig.der()
        assertTrue(d.size in 60..71 && d[1].toInt() == d.size - 2)
    }
}
