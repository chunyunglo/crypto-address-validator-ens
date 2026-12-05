# Crypto Address Validator (Bitcoin, Ethereum, ENS)

Validate and classify crypto addresses in bulk, completely offline. No API keys, no blockchain node, no rate limits.

## What it does

For every entry you supply it returns:

- **Ethereum addresses** (`0x...`): validity, EIP-55 checksum verification and the correctly checksummed form (handy for fixing all-lowercase addresses).
- **Bitcoin addresses**: Base58Check (P2PKH, P2SH) and Bech32/Bech32m (P2WPKH, P2WSH, Taproot P2TR) validation, network (mainnet, testnet, regtest), the address type and the embedded hash / witness program.
- **ENS names** (`name.eth`, etc.): normalised name (lowercase, Unicode NFC) and the EIP-137 namehash used on-chain.

**Important:** this Actor does not fetch balances, transactions or blocks. It only checks and decodes the values you give it. Use it to clean address lists before you query a block explorer or send funds.

## Input example

```json
{
  "addresses": [
    "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "foo.eth"
  ]
}
```

## Output example

```json
{
  "input": "foo.eth",
  "kind": "ens_name",
  "valid": true,
  "network": "ethereum",
  "address_type": null,
  "normalized": "foo.eth",
  "payload_hex": null,
  "witness_version": null,
  "namehash": "0xde9b09fd7c5f901e23a3f19fecc54828e9c848539801e86591bd9801b019f84f",
  "error": null
}
```

## Pricing

US$0.005 per batch of up to 1000 entries (one run = one billed event).

## Limits

- Up to 1000 entries per run, each up to 255 characters.
- ENS normalisation is basic (trim, lowercase, NFC). It is not the full ENSIP-15 algorithm, so exotic emoji or homoglyph names may differ from on-chain resolvers.
- A valid address says nothing about whether it exists or holds funds.
- Works as an MCP tool for AI agents as well as a normal Actor.

## Credits

Built on [base58](https://github.com/keis/base58) (MIT License) for Base58Check decoding, and [eth-utils](https://github.com/ethereum/eth-utils) and eth-hash (MIT License) with PyCryptodome (BSD-2-Clause) for EIP-55 checksums and Keccak-256. Bech32/Bech32m validation follows the public BIP-173 and BIP-350 specifications.


---
**Hosted version:** [Apify Store](https://apify.com/chun_yung_lo/crypto-address-validator-ens) · **Docs:** [https://chunyunglo.github.io/afw-tools/crypto-address-validator-ens/](https://chunyunglo.github.io/afw-tools/crypto-address-validator-ens/)
