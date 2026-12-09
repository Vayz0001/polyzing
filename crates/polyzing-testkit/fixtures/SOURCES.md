# Fixture sources (U2F)

Captured 2026-12-02 between 03:16 and 03:24 UTC from public, unauthenticated endpoints. No keys, tokens or logins were used.
Every file is either the response body exactly as received, or that body after a documented transform (see Transforms).

Reviewer: TBD (owner review before merge).

## Budget and method

- HTTP: `curl -sS --max-time 60 --compressed` (curl 8.5.0), one request at a time with at least 400 ms between requests; the two trade feeds were requested two at a time so both pages describe the same moment.
- Requests made in total: 52 HTTP (15 Polygon JSON-RPC to polygon-bor-rpc.publicnode.com, 10 data-api.polymarket.com, 26 gamma-api.polymarket.com, 1 docs.polymarket.com), of which 18 Gamma requests failed at connect (curl 35, connection reset) and were retried after 1-3 s, and 1 RPC request was refused (403, `eth_getLogs` by `blockHash` for a 2-day-old block needs an archive token on publicnode). Every route stayed far below its 25% budget [A §3.10].
- WebSocket: 6 connections to the CLOB market channel over about 3 minutes (3 reset at connect, 2 short probes, 1 capture of 103 s). The capture subscribed 640 tokens and received 293,573 frames (186 MB); only the frames listed below were kept.
- Public data only. Wallets appear only as public on-chain addresses. No Discord ids. Profile names, pseudonyms, bios and profile images in Data API rows are redacted.

## Transforms

- **Redact**: in Data API rows, every non-empty `name`, `pseudonym` and `bio` became `"redacted"` and every non-empty `profile_image` and `profile_image_optimized` became `"https://example.invalid/redacted.png"`. Empty strings stay empty. This is a text substitution on the body, so every other byte (number formatting included) is as received.
- **Truncate 50**: the top-level `data` array keeps its first 50 elements, cut byte for byte; `pagination` (with the real `next_cursor`) is unchanged. The full pages were 1,000 rows and about 1.29 MB each.
- Only the files marked below were transformed. "sha256 (received)" is the body as received; "sha256 (stored)" is the file in this directory.

## chain (Polygon PoS, chain id 137)

Decoding follows [oc §A2-A3]: OrderFilled topic0 `0xd543adfd..d8ee`, topics orderHash, maker, taker; data side (0 BUY, 1 SELL), tokenId, makerAmountFilled, takerAmountFilled, fee, builder, metadata. ERC-1155 TransferSingle topics operator, from, to. Log indices below are the receipt's `logIndex` in decimal.

### chain/receipt_v2_direct_match.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x2eae0813f8c4ea4baa25d754257f75381ce3190366eaecdf95f3b98377b69978"]}`
- Captured (UTC): 2026-12-02T03:16:59Z
- sha256 (received): `0702c58f0bb70b37f674913096fb72e3f8c3a232f389f05509542c934ebabb43` (8225 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A Protocol V2 (ExchangeV3) transaction's receipt and logs, and a **V2 direct match** [rel3 T1]. Block 98,217,569. Taker `0x891270ab71cfa3b7820641dd3cae08ab2a45e003` SELLs against maker `0x3ffda9af081465ed3820681c015cb12e4dd860f1` (BUY), same position id (top byte 1, binary module). Log 160: PositionManager TransferSingle goes wallet -> wallet (`0x891270ab..` -> `0x3ffda9af..`) with operator = ExchangeV3; neither side is the exchange. Log 164: the taker leg's OrderFilled has `taker` = ExchangeV3 (fee 3,090), followed by OrdersMatched (log 165). Maker leg log 158: makerAmountFilled 30,937,500 / takerAmountFilled 31,250,000, price 0.99.
- Found: The tx cited in research/review3/reliability.md T1 (`0x2eae0813f8..`), full hash recovered from the R1 probe files; re-fetched and decoded here.

### chain/receipt_v2_fill.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x33df0aa03dc8fcf369eeafbb41999a5027a74653f9fbc9d961b59b029bf6dc2b"]}`
- Captured (UTC): 2026-12-02T03:21:23Z
- sha256 (received): `4f8ca0a1921e14ff1bfaff0bdffda5899ecd171bb3f8542e04f4414fdf902c1b` (8225 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A fresh V2 fill receipt from the same block as `logs_v2_block_taker_legs.json` (block 98,317,454), so a decoder can check that the S1 taker-leg log (log 42 here) and the receipt agree. It is also a small direct match: TransferSingle log 38 goes `0x50ea9d870f0347402afbf9d42713bb857bda5963` -> `0xf50860faa024bbdb2b7cc2611de4b08f136db26e` with operator = ExchangeV3.
- Found: Picked from the `eth_getLogs` of block 98,317,454 (head minus 5 at capture) on ExchangeV3 and PositionManager; it was the first tx in that block.

### chain/logs_v2_block_taker_legs.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x5dc348e","toBlock":"0x5dc348e","address":"0xe3333700cA9d93003F00f0F71f8515005F6c00Aa","topics":["0xd543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee",null,null,"0x000000000000000000000000e3333700ca9d93003f00f0f71f8515005f6c00aa"]}]}`
- Captured (UTC): 2026-12-02T03:21:23Z
- sha256 (received): `4d09408128b826578bd9aba8e139d2800aedca48fca1cf28accf5b6a6eb61123` (28342 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: `eth_getLogs` response shape with the S1 filter: OrderFilled on ExchangeV3 with topic3 (`taker`) = ExchangeV3, one block (98,317,454). 26 logs, one per matched tx, each with `blockTimestamp` and `removed: false`. Contains the taker leg of `receipt_v2_fill.json`.
- Found: S1-style filter (OrderFilled with `taker` = ExchangeV3) on one block, head minus 5 at capture time; the body is in Source.

### chain/receipt_v2_mint_match.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x325056324831c89108792cb31c77af197220e35061952637886bd0bf5f5fee17"]}`
- Captured (UTC): 2026-12-02T03:17:42Z
- sha256 (received): `9957d98efd2390a944bd1f02663194b07d8e1a6e449f50cb3afdae349078a4b3` (12577 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A **V2 mint match**: both orders BUY complementary position ids `805411381993994176687239810476741076564418935212211289085508033236810334209` (maker `0x2bb85c00646fa9f88e53195ef4ddf023c41bbde0`, log 154) and `..334208` (taker `0x1bc32be106439240f59aa25668e613831a5cdc6e`, log 164, `taker` = ExchangeV3). BinaryModule mints both outcomes from 0x0 to the exchange (logs 156, 157, operator BinaryModule, PositionsSplit log 159), then the exchange sends each to its buyer (logs 160, 161). Shape: module -> exchange -> wallets [rel3 T1].
- Found: `eth_getLogs` of all ExchangeV3 OrderFilled over blocks 98,317,273-98,317,308, grouped by tx; a mint match is a tx whose maker legs BUY a different id from the taker's BUY.

### chain/receipt_v2_combo_fill.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x14ae0a20c632e7634bb7cb1aea9708d4c02272c01b817eb3fab70a76a3e23ace"]}`
- Captured (UTC): 2026-12-02T03:17:41Z
- sha256 (received): `d57c44985c327d716c43d3b5366f7db9c9562926c0451d4248c00ca3de82c76c` (16037 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A **combo fill** [rel3 T4]: position id `1787655744213485273510560157357555405114370074387136171179815713501110861824` has top byte 3 (CombinatorialModule). Taker `0x12ad6dff7f1cc61df52fab556c959ab558f71053` BUYs 294.86969 shares (log 489, `taker` = ExchangeV3, makerAmountFilled 34,140,620, fee 1,509,380) against two makers that BUY the complementary combo id ending `..861825` (logs 476, 478): a mint match through CombinatorialModule (logs 480-483), then exchange -> wallets (logs 484-486). The matching Data API rows are `data_api/v2_trades_combo_holder.json` and `data_api/v2_positions_combos_combo_holder.json`.
- Found: Same `eth_getLogs` search as the V2 mint match; 11 of 194 ExchangeV3 txs had a taker id with top byte 3. Chose a BUY so the taker holds the combo afterwards.

### chain/receipt_ctf_mint_match.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x56d359d9df03efbdfe83e3360ecbb4a8cf8852bdba3ab6da2177bb512a0306c7"]}`
- Captured (UTC): 2026-12-02T03:17:00Z
- sha256 (received): `8559889220a3423befaa26196dc2fe1ec304dc4936259340c9242d121d10bfdc` (26759 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A **CTF (v1) mint match** on the CTF Exchange [oc §A3]: five makers BUY id `6975227923..` at 0.02 (e.g. log 17: 1,010,200 / 50,510,000) while the taker `0x3ffda9af081465ed3820681c015cb12e4dd860f1` BUYs the complement `8389712439..` at 0.98 (log 29, `taker` = CTF Exchange). Collateral is split through adapter `0xada100874d00e3331d00f2007a9c336a65009718` (logs 13-15) and the exchange sends tokens to each buyer.
- Found: The tx cited in research/r1/pm-onchain-terms.md §A3 (`0x56d359d9..`), full hash from the R1 probe files.

### chain/receipt_ctf_direct_match.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x347506f2b54ee31bf62929cb769bc4de2c44132ce7f60d259e8bccd6bce4e492"]}`
- Captured (UTC): 2026-12-02T03:17:00Z
- sha256 (received): `2e96369a1f5bb9a037a8338d4dd734c340104b44754f39cd455ae999bbb110d4` (8235 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A **CTF direct match** [rel3 T2]: CTF TransferSingle log 228 goes seller `0x56b099971e1d78141ac93baa2a190689bdb9ce7c` -> buyer `0xed446954680979932092e970b443e6ae61e34f76` with operator = CTF Exchange. Taker leg log 233 (SELL, `taker` = CTF Exchange, fee 307,800).
- Found: The tx cited in research/review3/reliability.md T2 (`0x347506f2..`).

### chain/receipt_negrisk_direct_match.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x3bdf65b3aa51d557cec058933f135c7a439f61d3ad2eef01aa1844ea59319875"]}`
- Captured (UTC): 2026-12-02T03:17:01Z
- sha256 (received): `1fc04d4f7ff178e26f7130cf12fab9aeb18498ede6ded5e5053827faa34556d5` (7600 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A **Neg Risk CTF Exchange direct match** [rel3 T2]: CTF TransferSingle log 245 goes `0xdab715f754323c6c2c553ed5f264b3da3ee5a1be` -> `0xeb1d1cd1b31070fb34b1d1de20d700f59c9959b0` with operator = Neg Risk CTF Exchange; taker leg log 249 (BUY, `taker` = Neg Risk CTF Exchange).
- Found: The tx cited in research/review3/reliability.md T2 (`0x3bdf65b3..`).

### chain/receipt_negrisk_redeem.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0xf7cf5842efc14bf3644f44a58507a48758f27f4ef5e85b11d5aa54327b53f977"]}`
- Captured (UTC): 2026-12-02T03:17:02Z
- sha256 (received): `1764883e930d3a2c2786c417471b32a69ef64684e60ead5edd229b81e29bbd2e` (15956 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A **neg-risk redeem** with the wallet -> adapter -> burn shape [rel2 Q2]: CTF TransferBatch log 509 wallet `0x74957ea27ac4fbdee46d861fdae357859ff67fcf` -> NegRiskCtfCollateralAdapter `0xadA2005600Dec949baf300f4C6120000bDB6eAab`; log 510 adapter -> Neg Risk Adapter; logs 511-512 Neg Risk Adapter -> 0x0 (burn); log 514 PayoutRedemption with redeemer = Neg Risk Adapter; log 519 pUSD minted to the wallet. The wallet's own transfer is never to 0x0.
- Found: The tx cited in research/review2/reliability.md Q2 (`0xf7cf58..`), full hash from the R1 probe files.

### chain/receipt_negrisk_merge.json

- Source: `POST https://polygon-bor-rpc.publicnode.com` with body `{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x72059d366ef12c48e5183e7c9ed1454546c7618a3d187d33b2b674e5700ca8c9"]}`
- Captured (UTC): 2026-12-02T03:17:03Z
- sha256 (received): `69c932d971a8fb14a20eb8ab7053da31c1a0aeaede81e35908e3d1ab6f5f5e5f` (49203 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: A **neg-risk merge** with the same shape [rel2 Q2], four times in one tx: e.g. log 635 TransferBatch wallet `0x7704569eaeb331c942367aa041f3389615ff11f7` -> NegRiskCtfCollateralAdapter, log 636 -> Neg Risk Adapter, log 637 -> 0x0, log 639 PositionsMerge with stakeholder = Neg Risk Adapter, log 644 pUSD to the wallet. Repeats at logs 649-658, 663-672, 677-686.
- Found: The tx cited in research/review2/reliability.md Q2 (`0x72059d..`), full hash from the R1 probe files.

## data_api (https://data-api.polymarket.com)

### data_api/v2_trades_full_p1.json

- Source: `GET https://data-api.polymarket.com/v2/trades?taker_only=false&limit=100&_cb=1796181499946`
- Captured (UTC): 2026-12-02T03:18:19Z
- sha256 (received): `b44780c609948c6eb2c4577359e2f620317ed6ca7387f0170552c643c99146a6` (79882 bytes)
- sha256 (stored): `c69eca31b613cef62318593dd95cc08315adcd5dd7b791d1d29acbff3d7222ba` (76074 bytes). Profile fields redacted (see Transforms).
- Reviewer: TBD
- Proves: `/v2/trades` full feed (`taker_only=false`, maker legs included), page 1 of 2, requested in parallel with the taker feed page 1 (same `_cb`). Rows span timestamps 1,796,181,496-497; `pagination.has_more` true with a `next_cursor`.
- Found: Global feed, no filter.

### data_api/v2_trades_full_p2.json

- Source: `GET https://data-api.polymarket.com/v2/trades?taker_only=false&limit=100&cursor=eyJkYXRhIjp7InR5cGUiOiJ0cmFkZXMiLCJwYXJhbXMiOnsibCI6MTAwLCJ0cyI6MTc5NjE4MTQ5Niwic3EiOiI5ODMxNzM0MTAwMDE5MDE3NTAiLCJkIjoxMDB9fSwic2lnIjoiMWU0OGUxOWNhNTIxOGU2ZWJhM2YwN2Q1ODY4NmQ3MmEifQ&_cb=1796181500783`
- Captured (UTC): 2026-12-02T03:18:20Z
- sha256 (received): `2e95fd9f23e0e3dc95f84d49984428d8eda419140118e9faa4fa5760adb25ea9` (76989 bytes)
- sha256 (stored): `90001dd919ea6d0d230305e2f3fdeef4895e6a9ec0e17ebc1fe4783950d83680` (74471 bytes). Profile fields redacted (see Transforms).
- Reviewer: TBD
- Proves: Full feed page 2, fetched with page 1's `next_cursor` (same filters re-sent). Rows 1,796,181,493-496. All 49 taker-feed rows newer than this page's oldest timestamp appear in the full feed under (tx, wallet, token, side).
- Found: Cursor walk.

### data_api/v2_trades_taker_p1.json

- Source: `GET https://data-api.polymarket.com/v2/trades?taker_only=true&limit=100&_cb=1796181499946`
- Captured (UTC): 2026-12-02T03:18:19Z
- sha256 (received): `bf1f33d4f7194d2f6eb23014752921d43cb0bd24f7aa3be55c7d4466da49c1be` (78307 bytes)
- sha256 (stored): `2144cdb43f6cb3ecd0ea87ce0030088437ed9b33017fbf2d967b4d44d031d422` (75202 bytes). Profile fields redacted (see Transforms).
- Reviewer: TBD
- Proves: `/v2/trades` taker feed (`taker_only=true`), page 1 of 2, same moment as the full feed page 1. Rows 1,796,181,490-497.
- Found: Global feed, no filter.

### data_api/v2_trades_taker_p2.json

- Source: `GET https://data-api.polymarket.com/v2/trades?taker_only=true&limit=100&cursor=eyJkYXRhIjp7InR5cGUiOiJ0cmFkZXMiLCJwYXJhbXMiOnsibCI6MTAwLCJ0cyI6MTc5NjE4MTQ5MCwic3EiOiI5ODMxNzMzNzAwMDMyMDI2MzAiLCJkIjoxMDB9fSwic2lnIjoiYjdiN2Q4Njc4NzA2NzliYzUwYjdjMzQ1MWJlODUzZTgifQ&_cb=1796181500783`
- Captured (UTC): 2026-12-02T03:18:20Z
- sha256 (received): `b50b5cbb2cab7a93496ab257b9df0c4644f063cc9f7fc48ac0205e439842acf4` (80640 bytes)
- sha256 (stored): `bb6bac20b093cefa98ac3d0377e0657e2b5c34a532bc5b2bb56e220422a59e91` (77770 bytes). Profile fields redacted (see Transforms).
- Reviewer: TBD
- Proves: Taker feed page 2 via `next_cursor`. Rows 1,796,181,479-490.
- Found: Cursor walk.

### data_api/v2_positions_open_p1.json

- Source: `GET https://data-api.polymarket.com/v2/positions?user=0x3ffda9af081465ed3820681c015cb12e4dd860f1&status=OPEN&limit=1000`
- Captured (UTC): 2026-12-02T03:18:25Z
- sha256 (received): `c9ec48d4cb623aaaa8fa5717ecaaf0efa6d1a4e5e7f98921e3b0f9f227fb9ddf` (1288229 bytes)
- sha256 (stored): `e1b4e8732565f13ea9241b67a565833f91e3dd791eb2118428e5be74bb1fabe5` (63754 bytes). Truncated to the first 50 rows of `data`, then profile fields redacted (see Transforms).
- Reviewer: TBD
- Proves: `/v2/positions` OPEN, `limit=1000`, page 1 of a wallet with more than 1,000 OPEN rows (`0x3ffda9af081465ed3820681c015cb12e4dd860f1`, the 5-minute crypto market maker from [rel3 T5]). The response had 1,000 rows, `pagination` `{limit:1000, offset:0, has_more:true, next_cursor:..}`.
- Found: Wallet from [rel3 T5] and [oc §A3]; still over 2,000 OPEN rows at capture (page 2 also had `has_more: true`).

### data_api/v2_positions_open_p2.json

- Source: `GET https://data-api.polymarket.com/v2/positions?user=0x3ffda9af081465ed3820681c015cb12e4dd860f1&status=OPEN&limit=1000&cursor=eyJkYXRhIjp7InR5cGUiOiJwb3NpdGlvbnMiLCJwYXJhbXMiOnsibCI6MTAwMCwiZCI6MTAwMCwiayI6IjAuMDAwMCIsInQiOiIxMDA4Njg4NTUyOTQ4NDA5MjY5OTI2NjY5NjQzNzAzOTMzMTM4NDQ5MTQxODM3MDc5Njk2NzQ3Mzc1ODMxOTUzNDI4Mjk2MjM4NTU5ODYiLCJhIjoidSIsImF2IjoiMHgzZmZkYTlhZjA4MTQ2NWVkMzgyMDY4MWMwMTVjYjEyZTRkZDg2MGYxIiwic3QiOiJPUEVOIiwicyI6IkNVUlJFTlRfVkFMVUUiLCJkaXIiOiJERVNDIn19LCJzaWciOiI2MTRiMGRjYjY5MDdmNDQ4ZWU5NjgwOTg1OTUyNTQ5MyJ9`
- Captured (UTC): 2026-12-02T03:18:27Z
- sha256 (received): `32aa47f54711cbfbe013c6c7e1360386ad006e848fb23b2de9c0eb265ee8927c` (1286347 bytes)
- sha256 (stored): `9d0e23c1324a7cc52dc2b2ea596322cb3dbbb53dfb484d3d9fddfcc84deee699` (62435 bytes). Truncated to the first 50 rows of `data`, then profile fields redacted (see Transforms).
- Reviewer: TBD
- Proves: Page 2 of the same walk (fetched with page 1's `next_cursor`): `offset:1000`, `has_more:true`, a new `next_cursor`. Proves pagination continues past 1,000 rows.
- Found: Cursor walk.

### data_api/v2_trades_combo_holder.json

- Source: `GET https://data-api.polymarket.com/v2/trades?user=0x12ad6dff7f1cc61df52fab556c959ab558f71053&limit=50&_cb=1796181471754`
- Captured (UTC): 2026-12-02T03:17:51Z
- sha256 (received): `32722b2ab8c22ff8b03ca1e7421af242ab45a8d04e3c881a30775623e879a23b` (45783 bytes)
- sha256 (stored): `dda32f790566f0ea3487abddb175964474be0c1078ed58b5d6b2e014505d462a` (41383 bytes). Profile fields redacted (see Transforms).
- Reviewer: TBD
- Proves: `/v2/trades?user=` of the combo taker `0x12ad6dff7f1cc61df52fab556c959ab558f71053` (50 rows, `has_more` true). Contains the combo fill row: `transaction_hash` `0x14ae0a20..`, combo `condition_id` `0x03f3c6fcd1469ad0056e36dc42d7965c140000000000000000000000000000`, size 294.86969, price 0.1157820595 (= 34,140,620 / 294,869,690 from the chain), `outcome_index` 999 and empty `slug`/`outcome` (missing, not zero).
- Found: Requested about a minute after the fill was mined (block time 03:16:52 UTC).

### data_api/v2_positions_combos_combo_holder.json

- Source: `GET https://data-api.polymarket.com/v2/positions/combos?user=0x12ad6dff7f1cc61df52fab556c959ab558f71053&condition=0x03f3c6fcd1469ad0056e36dc42d7965c140000000000000000000000000000`
- Captured (UTC): 2026-12-02T03:18:04Z
- sha256 (received): `cfc100e8a717574a749b29f2fac87533f97c2fdec9bce7d1ad773f39d02fae78` (6219 bytes)
- sha256 (stored): same as received (no field to redact).
- Reviewer: TBD
- Proves: `/v2/positions/combos` row of the same holder for that combo: `combo_position_id` equals the chain id, `current_size` 294.86969, `status` OPEN, 5 legs (each with its own V2 `leg_position_id` and Gamma market).
- Found: `condition=` filter keeps the page to the one combo; the unfiltered first page was 100 rows and 759 KB.

### data_api/v2_tokens_combo.json

- Source: `GET https://data-api.polymarket.com/v2/tokens?token_id=1787655744213485273510560157357555405114370074387136171179815713501110861824`
- Captured (UTC): 2026-12-02T03:17:53Z
- sha256 (received): `8fe32e407a1038ee38753b70e5374b3a46d6ae9d5f16cd5b73c53abaca8f5ed0` (11 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: `/v2/tokens?token_id=<combo id>` returns `{"data":[]}`: combo ids are unknown to the token lookup [rel3 T4].
- Found: Same combo id.

## gamma (https://gamma-api.polymarket.com)

### gamma/markets_keyset_updated_p1.json

- Source: `GET https://gamma-api.polymarket.com/markets/keyset?limit=20&order=updatedAt&ascending=false&_cb=1796181527394`
- Captured (UTC): 2026-12-02T03:18:51Z
- sha256 (received): `04e69ac63547be041b6abe54182faf1eb02b14389b5084b6c728960a20d164c4` (117785 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: Gamma `/markets/keyset` page with **both versions**: market 1 is `version: "v1"`, markets 2-20 are `version: "v2"` (zero-padded `conditionId`). Both versions carry both `clobTokenIds` (a JSON-encoded string) and `positionIds` (an array), so ids must be chosen by `version`, not by which field is present. Has `next_cursor`.
- Found: `order=updatedAt&ascending=false`; `order=createdAt` gave an all-v1 page at that moment.

### gamma/markets_keyset_updated_p2.json

- Source: `GET https://gamma-api.polymarket.com/markets/keyset?limit=20&order=updatedAt&ascending=false&after_cursor=DAtdr7aWToY7cL7pxHZn0sq33OKQCvsr-9M2I9blixV7InYiOjEsImsiOiJtYXJrZXRzIiwib2giOiIwZWY2Mjg1MjhhNjQwZDQ4MGIxZDk4OWU2ZGJhOTcyOGE0YmMwZWY5ZTQ3NjIzMzhkOGU4NWIyZmZiMzJkMGZkIiwia2V5cyI6W3sidCI6InRpbWUiLCJ2IjoiMjAyNi0xMi0wMlQwMzoxODozOC40ODU1NzdaIn0seyJ0Ijoic3RyaW5nIiwidiI6Ijc0OTMyNzkifV19&_cb=1796181548850`
- Captured (UTC): 2026-12-02T03:19:12Z
- sha256 (received): `f8b4dcaa9e946bfbe75f0d58d9b8a1a6d7c0ba45c24fbca79bb74d85ec07d13b` (152784 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: Page 2 of the same walk via `after_cursor` (all v1 at that moment).
- Found: Cursor walk.

## contracts

### contracts/contracts.md

- Source: `GET https://docs.polymarket.com/resources/contracts.md`
- Captured (UTC): 2026-12-02T03:19:59Z
- sha256 (received): `3e87e2f9273eb287874794638b195846f37389caa98da8c9004629ff096b8958` (15519 bytes)
- sha256 (stored): same as received.
- Reviewer: TBD
- Proves: The Polymarket contracts page as Markdown, for the registry diff [oc §A1-A3, rel2 Q4]. Lists CtfCollateralAdapter `0xAdA100Db00Ca00073811820692005400218FcE1f` and NegRiskCtfCollateralAdapter `0xadA2005600Dec949baf300f4C6120000bDB6eAab` among others.
- Found: Docs page fetched as Markdown.

## clob (wss://ws-subscriptions-clob.polymarket.com/ws/market)

Captured with the bun script below (bun 1.4.5; curl 8.5 has no WebSocket support). Connection opened 2026-12-02T03:21:28.594Z, first frame 2026-12-02T03:21:30.903Z, closed 2026-12-02T03:23:13.947Z (the script stops once it has 30 `price_change` frames with `best_bid`/`best_ask`, a `tick_size_change`, a `last_trade_price` and a `book`). Frames are stored as the exact text received.

Subscribe frame: `{"type":"market","assets_ids":[<640 ids>],"initial_dump":true,"level":2,"custom_feature_enabled":false}`. The 640 ids (sha256 of the id list as JSON: `2305b1fb263c8c2a9b826ea4c559fa7302ff7b3735e10a04119ba25e16fdb360`) are the CLOB ids of open, order-book markets from these Gamma pages, captured just before: the 100 markets ending soonest (mostly V2 5-minute crypto markets, for tick-size changes near expiry) followed by the top markets by 24 h volume, deduplicated and cut at 640:
- `GET https://gamma-api.polymarket.com/markets/keyset?limit=100&order=endDate&ascending=true&closed=false&end_date_min=2026-12-02T03%3A20%3A36.262Z` at 2026-12-02T03:20:46Z
- `GET https://gamma-api.polymarket.com/markets/keyset?limit=100&order=volume24hr&ascending=false&closed=false&after_cursor=rxu9LUUwJOUi_per2NWzFHaHnQnDh7PDAjakp1uAoOV7InYiOjEsImsiOiJtYXJrZXRzIiwib2giOiI1NjczMWE5N2U1YzY1ZTk2N2RjZjJkZWE4M2RhOWI4ZjU1ZGRhNTk0NTJmNTI5MDZlZmNiN2JmNDY2Njc1MDBjIiwia2V5cyI6W3sidCI6ImZsb2F0IiwidiI6MzU5MjguMDE2Mjk5OTk5OTk2fSx7InQiOiJzdHJpbmciLCJ2IjoiNzM2MjM2NCJ9XX0` at 2026-12-02T03:19:31Z
- `GET https://gamma-api.polymarket.com/markets/keyset?limit=100&order=volume24hr&ascending=false&closed=false&after_cursor=7VzlbRv1uWy6iaT122zNxQUrc26h7gvHwmSIHG_KqCh7InYiOjEsImsiOiJtYXJrZXRzIiwib2giOiI1NjczMWE5N2U1YzY1ZTk2N2RjZjJkZWE4M2RhOWI4ZjU1ZGRhNTk0NTJmNTI5MDZlZmNiN2JmNDY2Njc1MDBjIiwia2V5cyI6W3sidCI6ImZsb2F0IiwidiI6NjQxMDQuNDM0MDAwMDAwMDF9LHsidCI6InN0cmluZyIsInYiOiI2ODI3MTIifV19` at 2026-12-02T03:19:24Z
- `GET https://gamma-api.polymarket.com/markets/keyset?limit=100&order=volume24hr&ascending=false&closed=false` at 2026-12-02T03:19:15Z

Frame counts seen during the capture: price_change 290312, book 2163, last_trade_price 1086, PONG 10, tick_size_change 1.

### clob/market_first_frame.json

- Captured (UTC): 2026-12-02T03:21:30.903Z
- sha256: `ea30ee6284d4223d95cd6b78429ab267ec254b1ff49fed33fe06cb451e225491` (1840803 bytes, as received)
- Reviewer: TBD
- Proves: the first frame after subscribing is one JSON array of 638 `book` events, about 1.8 MB [ws §4]. Each has `market`, `asset_id`, `timestamp` (ms string), `hash`, `bids`/`asks` (`price`, `size` strings), `tick_size` and `last_trade_price`. 640 ids were subscribed and 638 books came back, so a missing book is normal.

### clob/market_frames.jsonl

- Captured (UTC): 2026-12-02T03:21:30.903Z to 2026-12-02T03:23:13.947Z
- sha256: `454f37c3b95fdce80181a257441efe5c2e64a4e8a8a904082db47ab5621dc5bf` (29595 bytes; one frame per line, each line the exact frame text)
- Reviewer: TBD
- Proves: 30 `price_change` frames (each a single object whose `price_changes` carry `best_bid` and `best_ask`; in all 30, one frame covers both tokens of a market), 3 later `book` frames, 5 `last_trade_price` frames, and 1 `tick_size_change` (last line: V2 market `0x01b4731c..`, `old_tick_size` 0.01, `new_tick_size` 0.001). Lines are in arrival order; the price_change lines are consecutive frames from the start of the stream.

### Capture script (sha256 `438853eafc3792ef6487d625b0e824b9aaba56a76dfaf0eb7217e0537a083479`)

It ran outside the repo from the session scratchpad. Its text, for review:

```ts
// U2F CLOB market-channel capture. Public data only, no auth, one connection.
// Usage: bun ws_capture.ts <tokens.json> <out_dir> <max_seconds>
// Writes: first_frame.json (raw text of the first frame), frames.jsonl (raw text of the kept
// later frames, one per line), meta.json (subscribe frame, UTC times, counts).
import { writeFileSync, readFileSync } from "node:fs";

const [tokensPath, outDir, maxSecondsArg] = process.argv.slice(2);
if (!tokensPath || !outDir) throw new Error("usage: bun ws_capture.ts <tokens.json> <out_dir> <max_seconds>");
const maxSeconds = Number(maxSecondsArg ?? "600");
const tokens: string[] = JSON.parse(readFileSync(tokensPath, "utf8"));
const URL_ = "wss://ws-subscriptions-clob.polymarket.com/ws/market";
const subscribe = { type: "market", assets_ids: tokens, initial_dump: true, level: 2, custom_feature_enabled: false };

const KEEP = { price_change: 30, tick_size_change: 5, last_trade_price: 5, book: 3 } as const;
type Kind = keyof typeof KEEP;
const kept: Record<Kind, number> = { price_change: 0, tick_size_change: 0, last_trade_price: 0, book: 0 };
const seen: Record<string, number> = {};
const lines: string[] = [];
const times: { kind: string; utc: string }[] = [];
let firstFrame: string | null = null;
let firstFrameUtc: string | null = null;
let frames = 0;
let bytes = 0;
const startedUtc = new Date().toISOString();

const done = () =>
  kept.price_change >= KEEP.price_change && kept.tick_size_change >= 1 && kept.last_trade_price >= 1 && kept.book >= 1;

const ws = new WebSocket(URL_);
const ping = setInterval(() => ws.readyState === WebSocket.OPEN && ws.send("PING"), 10_000);
const connectTimer = setTimeout(() => { console.error("connect timeout"); finish(2); }, 15_000);
const stopTimer = setTimeout(() => finish(0), maxSeconds * 1000);

function finish(code: number) {
  clearInterval(ping);
  clearTimeout(connectTimer);
  clearTimeout(stopTimer);
  try { ws.close(); } catch {}
  if (firstFrame !== null) writeFileSync(outDir + "/first_frame.json", firstFrame);
  writeFileSync(outDir + "/frames.jsonl", lines.join("\n") + (lines.length ? "\n" : ""));
  writeFileSync(outDir + "/meta.json", JSON.stringify({ url: URL_, subscribe_token_count: tokens.length,
    subscribe_frame_shape: { ...subscribe, assets_ids: "<" + tokens.length + " ids from tokens.json>" },
    started_utc: startedUtc, first_frame_utc: firstFrameUtc, ended_utc: new Date().toISOString(),
    frames, bytes, event_types_seen: seen, kept, kept_times: times }, null, 1));
  console.log(JSON.stringify({ frames, bytes, seen, kept }));
  process.exit(code);
}

ws.onopen = () => { clearTimeout(connectTimer); ws.send(JSON.stringify(subscribe)); };
ws.onerror = (e) => { console.error("ws error", (e as ErrorEvent).message); finish(3); };
ws.onclose = (e) => { console.error("closed", e.code, e.reason); finish(firstFrame === null ? 4 : 0); };
ws.onmessage = (ev) => {
  const text = typeof ev.data === "string" ? ev.data : new TextDecoder().decode(ev.data as ArrayBuffer);
  frames += 1;
  bytes += text.length;
  if (text === "PONG") { seen.PONG = (seen.PONG ?? 0) + 1; return; }
  if (firstFrame === null) { firstFrame = text; firstFrameUtc = new Date().toISOString(); return; }
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { seen.unparsed = (seen.unparsed ?? 0) + 1; return; }
  const events = (Array.isArray(parsed) ? parsed : [parsed]) as { event_type?: string; price_changes?: { best_bid?: string; best_ask?: string }[] }[];
  const types = new Set(events.map((e) => e.event_type ?? "none"));
  for (const t of types) seen[t] = (seen[t] ?? 0) + 1;
  // A frame is kept once, under the first of its types that still has room.
  for (const t of types) {
    if (!(t in KEEP)) continue;
    const k = t as Kind;
    if (kept[k] >= KEEP[k]) continue;
    if (k === "price_change" && !events.some((e) => e.price_changes?.some((p) => p.best_bid !== undefined && p.best_ask !== undefined))) continue;
    kept[k] += 1;
    lines.push(text);
    times.push({ kind: k, utc: new Date().toISOString() });
    break;
  }
  if (done()) finish(0);
};
```


## recorded (U2F-b)

### recorded/wallets-book-2026-12-07/

- Source: `polyzing record` (U45g, main at 862c9ff, release build) against live public data, started 2026-12-07T17:41:22.576Z, 10 minutes, stop `duration`, not truncated, no drops.
- Command: `polyzing record --out <dir> --duration 10m --wallet 0x280e296e5f14091642208ac24614826d9902fbd8 --wallet 0x0cb038487586d1119b165466072e9baf666f3a90 --wallet 0x92233ffb0255e97f5bea42e709f793c0b19bd8ac --book-token 63999032353053754768718274419640326763623447943560609546291253948082774563694 --max-bytes 16777216`, with `POLYZING_SOURCES=chain_trades,chain_wallet_fills,chain_wallet_transfers,chain_resolutions,chain_heads,positions,resolutions,clob_books,clob_lifecycle` and every other setting at its default (RPC: the default keyless publicnode and dRPC endpoints; Data API, CLOB and its market WebSocket at their default origins). No keys, tokens or logins.
- Why these parts: earlier test runs that day showed the format records everything the app fetches. The Gamma catalogue sync (about 16 MB in 9 s), the Data API reconciler's global trade feed (about 830 KB every 15 s) and a market-wide `--large-trade` rule (every Polymarket trade on chain) each fill a 16 MiB recording within about 80 s, so they are switched off. `--lifecycle` and `--large-trade` are not used; the U2F fixtures already cover listings and V2 fills, and U38 replays on top of them.
- Inputs: three public wallets picked on 2026-12-07 from the public `/v2/trades` feed for recent activity and few open positions (1 to 35); the book token is the "Under" outcome of the Venezia FC vs. US Sassuolo Calcio O/U 2.5 market, live during the recording.
- Budgets (manifest, busiest 10 s against the 25% limit): data_api 4/200, data_api_trades 0/75, data_api_positions 3/50, gamma_markets 0/75, clob_books 2/125. None breached.
- Content: 520 HTTP exchanges (Data API and Polygon JSON-RPC), 17,385 WebSocket frames (CLOB market channel and RPC subscriptions), and 98 alerts: 96 `position.changed` fired for the followed wallets, and one `book.price_move` fired and cleared on the book token.
- Privacy: the recorder writes no hosts, URL paths of RPC endpoints, request headers or Discord ids; Data API profile fields are redacted as in Transforms; RPC error messages are omitted. A scan for http://, wss://, the provider hosts, polymarket.com, discord, authorization, user-agent and api keys found nothing; the only https:// text is public market icon URLs inside Data API rows.
- sha256 and bytes (stored, as written by the recorder, no transform):
```
7650b04f310b772e51232ef55f323f05753c02c7d48753ecb8780d609c8f20be  manifest.json
d1a00faf65b68e302bc86f5a26e85f3757fd2c79127614378fc6dbbf14882b99  http.jsonl
d7c1f6f84f72d60f043132febc00e10423f48e31936d3b0a4949db7282ae482a  ws.jsonl
40318d61b674bf6f3b4334e0c3eaa2ed2b514027b4517878936f49f8fccc5564  alerts.jsonl
    1515 manifest.json
 2689022 http.jsonl
13523900 ws.jsonl
   58850 alerts.jsonl
16273287 total
```
- Reviewer: TBD (owner review before merge).
