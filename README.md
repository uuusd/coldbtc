# ColdBTC: an air-gapped Bitcoin transaction signer for Android

> ⚠️ **Disclaimer**: This software is provided "as is", without warranty of any kind, and **has not been audited by a third party**. You are solely responsible for your keys and funds: start with small amounts. Please report security issues privately as described in [SECURITY.md](SECURITY.md), not as public issues.

Install it on a phone that never goes online. **BlueWallet** on your online phone is the watch-only wallet; the two devices talk only through QR codes.

## Scope

- `bc1q` (native SegWit, BIP84 `m/84'/0'/0'`) single-sig on Bitcoin mainnet only.
- Transactions only, `SIGHASH_ALL` only. No multisig, no Taproot, no message signing, no spending from `1` / `3` addresses. Recipients can be any standard address.
- BlueWallet only (tested against the 8.0.6 source).

## Installation

1. Download `coldbtc-<version>.apk` from [GitHub Releases](../../releases), **verify it** (below), copy it to the offline phone over USB and install it. Requires Android 11+.
2. The manifest never requests `INTERNET`.
3. The offline phone must have a screen lock. ⚠️ Never remove the screen lock later: Android permanently invalidates the Keystore keys. Importing the same recovery words again repairs the wallet in place.

```bash
sha256sum coldbtc-<version>.apk
apksigner verify --print-certs coldbtc-<version>.apk
```

`Signer #1 certificate SHA-256 digest` must be:

```
6cc257de4a96ffe8f494a53bb3966284cdd5ea2f813386c0f90251afd385e75e
```

Do not install an APK with a different fingerprint.

## Use

1. Import 12 to 24 recovery words (optional BIP39 passphrase), or generate 24 words.
2. Wallet page → **Connect BlueWallet**. In BlueWallet: add wallet → import wallet → scan or import a file. Then compare receive address #0 on both devices.
3. Receiving: the address BlueWallet shows must be in this app's receive list, character by character.
4. Paying: BlueWallet builds the transaction and shows an animated QR code → scan it here → review → authenticate and sign → in BlueWallet scan the signed transaction → send.

## Review rules

- The total spent, the fee bound, the number of recipients and the sign button stay at the bottom. Warnings come first, then every recipient, the fee and the change. With two or more outputs leaving the wallet, each must be opened and confirmed one by one; a single recipient must have been fully on the screen.
- Change counts as change only if its address is derived from this wallet's own keys. A request that claims change which does not match is refused.
- Change or own receive addresses with an index of 500 or more are red: a restored wallet may not find them.
- Every input must belong to this wallet. Other script types, other signature types, existing signatures, duplicate inputs and unknown output scripts are refused.
- Fee: yellow above 100 sat/vB or 10% of the payment. Red, with an explicit acknowledgement, above 500 sat/vB, above 0.01 BTC, above the payment itself (and 20,000 sat), or from half of the coins spent. Without a payment (consolidation): yellow from 5%, red from 25% of the coins spent.
- Recipients are shown as "never signed" or "signed N times"; an address whose first and last characters match a known one but which is different is red.

### Input amounts

BlueWallet's SegWit PSBTs do not contain the previous transactions, so input amounts are only claims of the online phone. With one input a false amount makes the signature invalid. With several inputs, a compromised online phone could ask twice, lie about a different input each time, and combine the valid signatures into a transaction with a fee you never saw.

The app therefore remembers the highest amount it has signed for each coin before it shows a signature. If the claims for a coin differ, the review turns red and shows the worst-case fee. If the request contains the full previous transaction, its id and the amount are checked. This record exists only on this device: it is not carried over when you clear the app data, reinstall, or use the same words on another device. If the app notices that the record was lost, a payment with several unproven inputs is red and needs an explicit acknowledgement.

## Security design

- No network permission, no screenshots, overlay windows hidden, no backup of app data.
- The seed is encrypted with an Android Keystore key (StrongBox if available, otherwise TEE), needs authentication for every signature and is wiped afterwards.
- Recovery words, the BIP39 passphrase and the in-app keyboard are hidden from accessibility services, so a screen reader cannot be used to enter or read them.
- The stored public record of a wallet has a checksum: after accidental damage its addresses are no longer shown. This does not stop an attacker with root access.
- Before signing, public keys are derived again from the seed and compared; after signing, the signature is verified before it is shown. RFC 6979 nonces, low-s.
- Untrusted QR data is checked for length and structure before parsing; PSBTs are parsed strictly.
- Dependency checksums are pinned in `gradle/verification-metadata.xml`.

## Building and tests

Requires JDK 17 and the Android SDK (platform 35).

```bash
./gradlew testDebugUnitTest
./gradlew assembleRelease       # unsigned without keystore.properties
tools/interop/run.sh <dir with node_modules> <BlueWallet source dir>
```

Unit tests include the public vectors of BIP32, BIP84, BIP143 and BIP173/350. The interop test runs BlueWallet's own QR module in a container without network access, checks pairing, combining and extracting the transaction, and verifies every signature independently.

## License

GPL-3.0. This project is not affiliated with BlueWallet or Keystone; their names are used only to describe compatibility.
