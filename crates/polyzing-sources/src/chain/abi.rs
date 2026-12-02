//! Event topic0 constants and ABI word decoding for the exchanges, the ledgers and resolution ([oc
//! §A2]).
//!
//! The topics are the keccak-256 hashes of the canonical signatures in [oc §A2], computed there
//! with `web3_sha3`. They are written out rather than hashed here because the workspace carries no
//! keccak implementation; the decode tests check every topic that U2F recorded against its logs.

use polyzing_core::ids::Wallet;

/// One 32-byte ABI word, big-endian.
pub type Word = [u8; 32];

/// `OrderFilled(bytes32 indexed orderHash, address indexed maker, address indexed taker, uint8
/// side, uint256 tokenId, uint256 makerAmountFilled, uint256 takerAmountFilled, uint256 fee,
/// bytes32 builder, bytes32 metadata)`: the same topic on the CTF, Neg Risk CTF and V3 exchanges.
pub const ORDER_FILLED: Word =
    topic("d543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee");

/// `OrdersMatched(bytes32 indexed takerOrderHash, address indexed takerOrderMaker, uint8 side,
/// uint256 tokenId, uint256 makerAmountFilled, uint256 takerAmountFilled)`: one per taker order.
/// Not decoded: the taker's `OrderFilled` carries the same leg.
pub const ORDERS_MATCHED: Word =
    topic("174b3811690657c217184f89418266767c87e4805d09680c39fc9c031c0cab7c");

/// `FeeCharged(address indexed receiver, uint256 amount)`. Not decoded.
pub const FEE_CHARGED: Word =
    topic("55bb3cade9d43b798a4fe5ffdd05024b2d7870df53920673bfc7e68047cd0ab1");

/// ERC-1155 `TransferSingle(address indexed operator, address indexed from, address indexed to,
/// uint256 id, uint256 value)` on Conditional Tokens and the PositionManager.
pub const TRANSFER_SINGLE: Word =
    topic("c3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62");

/// ERC-1155 `TransferBatch(address indexed operator, address indexed from, address indexed to,
/// uint256[] ids, uint256[] values)`.
pub const TRANSFER_BATCH: Word =
    topic("4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb");

/// CTF `PositionSplit(address indexed stakeholder, address collateralToken, bytes32 indexed
/// parentCollectionId, bytes32 indexed conditionId, uint256[] partition, uint256 amount)`.
pub const CTF_POSITION_SPLIT: Word =
    topic("2e6bb91f8cbcda0c93623c54d0403a43514fabc40084ec96b6d5379a74786298");

/// CTF `PositionsMerge`, with `PositionSplit`'s parameters.
pub const CTF_POSITIONS_MERGE: Word =
    topic("6f13ca62553fcc2bcd2372180a43949c1e4cebba603901ede2f4e14f36b282ca");

/// CTF `PayoutRedemption(address indexed redeemer, address indexed collateralToken, bytes32
/// indexed parentCollectionId, bytes32 conditionId, uint256[] indexSets, uint256 payout)`.
pub const CTF_PAYOUT_REDEMPTION: Word =
    topic("2682012a4a4f1973119f1c9b90745d1bd91fa2bab387344f044cb3586864d18d");

/// CTF `ConditionPreparation(bytes32,address,bytes32,uint256)`: a new condition. Not decoded.
pub const CTF_CONDITION_PREPARATION: Word =
    topic("ab3760c3bd2bb38b5bcf54dc79802ed67338b4cf29f3054ded67ed24661e4177");

/// CTF `ConditionResolution(bytes32 indexed conditionId, address indexed oracle, bytes32 indexed
/// questionId, uint256 outcomeSlotCount, uint256[] payoutNumerators)`.
pub const CTF_CONDITION_RESOLUTION: Word =
    topic("b44d84d3289691f71497564b85d4233648d9dbae8cbdbb4329f301c3a0185894");

/// V2 `ConditionResolved(bytes31 indexed conditionId, uint256[] result)`, from the modules.
pub const V2_CONDITION_RESOLVED: Word =
    topic("e560c1a2847d4cf2e66de11fe592605556989449f38cc3ab96e2e287daa68caa");

/// V2 `ResultReported(address,bytes31,uint256[])`, from the modules. Not decoded.
pub const V2_RESULT_REPORTED: Word =
    topic("669c053fe14f2493990c0c90d8d2870cd45e2630b34b8a2b4f02869301987713");

/// V2 `PositionsSplit(address,bytes31,address,address,uint256)`, from the modules.
pub const V2_POSITIONS_SPLIT: Word =
    topic("b6a6b8b17a43b07b9359dd12d304e42077eede9e672f8646144842c8604582a4");

/// V2 `PositionsMerged(address,bytes31,address,uint256)`, from the modules.
pub const V2_POSITIONS_MERGED: Word =
    topic("f233f7be4ce81130a78e8eb2fa626497586c56094d27bfec2e196471e9c60301");

/// V2 `PositionRedeemed(address,uint256,address,uint256,uint256)`, from the modules.
pub const V2_POSITION_REDEEMED: Word =
    topic("4fd474b703f46b453536518b4cbc159dfbea6fd663233763d321a9bc8ccdf97f");

/// V2 `PositionConverted(address,bytes29,address,uint256,uint256)`, from the neg-risk module.
pub const V2_POSITION_CONVERTED: Word =
    topic("975e919c2cacb75b8a9fc78ddf455a5211812df2f388c877c8d3adfe156e2779");

/// The events PolyZing decodes, by topic0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Topic {
    /// [`ORDER_FILLED`].
    OrderFilled,
    /// [`TRANSFER_SINGLE`].
    TransferSingle,
    /// [`TRANSFER_BATCH`].
    TransferBatch,
    /// [`CTF_CONDITION_RESOLUTION`].
    CtfConditionResolution,
    /// [`V2_CONDITION_RESOLVED`].
    V2ConditionResolved,
    /// [`CTF_POSITION_SPLIT`].
    CtfPositionSplit,
    /// [`CTF_POSITIONS_MERGE`].
    CtfPositionsMerge,
    /// [`CTF_PAYOUT_REDEMPTION`].
    CtfPayoutRedemption,
    /// [`V2_POSITIONS_SPLIT`].
    V2PositionsSplit,
    /// [`V2_POSITIONS_MERGED`].
    V2PositionsMerged,
    /// [`V2_POSITION_REDEEMED`].
    V2PositionRedeemed,
    /// [`V2_POSITION_CONVERTED`].
    V2PositionConverted,
}

impl Topic {
    /// Every decoded event.
    pub const ALL: [Self; 12] = [
        Self::OrderFilled,
        Self::TransferSingle,
        Self::TransferBatch,
        Self::CtfConditionResolution,
        Self::V2ConditionResolved,
        Self::CtfPositionSplit,
        Self::CtfPositionsMerge,
        Self::CtfPayoutRedemption,
        Self::V2PositionsSplit,
        Self::V2PositionsMerged,
        Self::V2PositionRedeemed,
        Self::V2PositionConverted,
    ];

    /// The event's topic0.
    #[must_use]
    pub const fn topic0(self) -> Word {
        match self {
            Self::OrderFilled => ORDER_FILLED,
            Self::TransferSingle => TRANSFER_SINGLE,
            Self::TransferBatch => TRANSFER_BATCH,
            Self::CtfConditionResolution => CTF_CONDITION_RESOLUTION,
            Self::V2ConditionResolved => V2_CONDITION_RESOLVED,
            Self::CtfPositionSplit => CTF_POSITION_SPLIT,
            Self::CtfPositionsMerge => CTF_POSITIONS_MERGE,
            Self::CtfPayoutRedemption => CTF_PAYOUT_REDEMPTION,
            Self::V2PositionsSplit => V2_POSITIONS_SPLIT,
            Self::V2PositionsMerged => V2_POSITIONS_MERGED,
            Self::V2PositionRedeemed => V2_POSITION_REDEEMED,
            Self::V2PositionConverted => V2_POSITION_CONVERTED,
        }
    }

    /// The decoded event whose topic0 is `topic0`, if any. Receipt readers filter with it before
    /// decoding, so the other logs of a receipt are not counted as unknown.
    #[must_use]
    pub fn of(topic0: &Word) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|topic| topic.topic0() == *topic0)
    }
}

/// The 32 bytes written as 64 hex digits. Malformed text gives all zeros, which a unit test
/// refuses for every constant, so a typo fails the build's tests rather than panicking.
const fn topic(hex: &str) -> Word {
    let digits = hex.as_bytes();
    let mut word = [0u8; 32];
    if digits.len() != 64 {
        return [0; 32];
    }
    let mut at = 0;
    while at < 32 {
        let (Some(high), Some(low)) = (nibble(digits[2 * at]), nibble(digits[2 * at + 1])) else {
            return [0; 32];
        };
        word[at] = (high << 4) | low;
        at += 1;
    }
    word
}

/// The value of one hex digit of either case.
const fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Why a log's topics or data do not fit its event's ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum AbiError {
    /// The event has a fixed number of topics and the log has another.
    #[error("expected {expected} topics, found {found}")]
    TopicCount {
        /// The event's topics, topic0 included.
        expected: usize,
        /// The log's topics.
        found: usize,
    },
    /// The data is not a whole number of 32-byte words.
    #[error("data is not a whole number of 32-byte words")]
    Ragged,
    /// The event's layout takes a number of data words and the log has another: a fixed count,
    /// or for an event with arrays, the head and the tails its offsets and lengths give.
    #[error("expected {expected} data words, found {found}")]
    WordCount {
        /// The event's words.
        expected: usize,
        /// The log's words.
        found: usize,
    },
    /// A word the event needs is past the end of the data.
    #[error("data word {index} is missing")]
    Missing {
        /// The word's index.
        index: usize,
    },
    /// An address word or topic with non-zero bytes above the 20 address bytes.
    #[error("an address has non-zero padding")]
    NotAnAddress,
    /// A word that must hold a small integer (a side, an offset, a length) holds more.
    #[error("a small integer word is out of range")]
    OutOfRange,
    /// A dynamic array not where the canonical encoding puts it (an offset into the head, onto
    /// another array or past a gap) or running past the data.
    #[error("a dynamic array is not where the canonical encoding puts it")]
    BadArray,
    /// Arrays or counts that must agree (ids and values, slots and payouts) do not.
    #[error("paired arrays or counts differ in length")]
    LengthMismatch,
    /// A `bytes31` topic with a non-zero last byte.
    #[error("a bytes31 value has a non-zero last byte")]
    NotBytes31,
    /// An amount above the `i64` micro-unit range of `Shares`, far beyond any real transfer.
    #[error("an amount above the i64 micro-unit range")]
    AmountTooLarge,
    /// An `OrderFilled` side other than 0 (buy) or 1 (sell).
    #[error("side is neither 0 (buy) nor 1 (sell)")]
    BadSide,
}

/// A log's data read as 32-byte ABI words, with bounds checked on every read.
#[derive(Clone, Copy, Debug)]
pub struct Words<'a> {
    data: &'a [u8],
}

impl<'a> Words<'a> {
    /// `data` as words.
    ///
    /// # Errors
    ///
    /// [`AbiError::Ragged`] when its length is not a multiple of 32.
    pub fn new(data: &'a [u8]) -> Result<Self, AbiError> {
        if data.len().is_multiple_of(32) {
            Ok(Self { data })
        } else {
            Err(AbiError::Ragged)
        }
    }

    /// The number of words.
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len() / 32
    }

    /// Whether there are no words.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// These words, if there are exactly `expected` of them.
    ///
    /// # Errors
    ///
    /// [`AbiError::WordCount`] otherwise.
    pub fn exactly(self, expected: usize) -> Result<Self, AbiError> {
        if self.len() == expected {
            Ok(self)
        } else {
            Err(AbiError::WordCount {
                expected,
                found: self.len(),
            })
        }
    }

    /// Word `index`.
    ///
    /// # Errors
    ///
    /// [`AbiError::Missing`] past the end of the data.
    pub fn word(&self, index: usize) -> Result<Word, AbiError> {
        let missing = AbiError::Missing { index };
        let start = index.checked_mul(32).ok_or(missing)?;
        let end = start.checked_add(32).ok_or(missing)?;
        self.data
            .get(start..end)
            .and_then(|bytes| Word::try_from(bytes).ok())
            .ok_or(missing)
    }

    /// The tails after a head of `head` words, to read in order.
    #[must_use]
    pub fn tails(self, head: usize) -> Tails<'a> {
        Tails {
            words: self,
            head,
            next: head,
        }
    }
}

/// The dynamic tails of a canonical ABI encoding, the one `emit` and `abi.encode` produce, read
/// in order: the first starts right after the head, each next one where the previous ends, and
/// the last ends with the data. Any other layout (an offset into the head or onto another
/// array, a gap, trailing words) is refused, so a log's data has one reading.
#[derive(Clone, Copy, Debug)]
pub struct Tails<'a> {
    words: Words<'a>,
    head: usize,
    next: usize,
}

impl Tails<'_> {
    /// The next tail: the `uint256[]` whose byte offset is in head word `slot`, a length word
    /// and that many words.
    ///
    /// # Errors
    ///
    /// [`AbiError::Missing`] without the head word, [`AbiError::BadArray`] when `slot` is not
    /// in the head, the offset is not where this tail starts, or the array runs past the data.
    pub fn uint_array(&mut self, slot: usize) -> Result<Vec<Word>, AbiError> {
        if slot >= self.head {
            return Err(AbiError::BadArray);
        }
        let offset = small_usize(&self.words.word(slot)?).map_err(|_| AbiError::BadArray)?;
        if Some(offset) != self.next.checked_mul(32) {
            return Err(AbiError::BadArray);
        }
        let length_word = self.words.word(self.next).map_err(|_| AbiError::BadArray)?;
        let length = small_usize(&length_word).map_err(|_| AbiError::BadArray)?;
        let first = self.next.checked_add(1).ok_or(AbiError::BadArray)?;
        let end = first.checked_add(length).ok_or(AbiError::BadArray)?;
        if end > self.words.len() {
            return Err(AbiError::BadArray);
        }
        let array = (first..end)
            .map(|index| self.words.word(index))
            .collect::<Result<_, _>>()?;
        self.next = end;
        Ok(array)
    }

    /// Ends the reading: the tails read must end with the data.
    ///
    /// # Errors
    ///
    /// [`AbiError::WordCount`] when words are left over.
    pub fn end(self) -> Result<(), AbiError> {
        if self.next == self.words.len() {
            Ok(())
        } else {
            Err(AbiError::WordCount {
                expected: self.next,
                found: self.words.len(),
            })
        }
    }
}

/// The address in the low 20 bytes of an ABI word or an indexed topic.
///
/// # Errors
///
/// [`AbiError::NotAnAddress`] when any of the 12 bytes above it is non-zero.
pub fn address(word: &Word) -> Result<Wallet, AbiError> {
    let (padding, address) = word.split_at(12);
    if padding.iter().any(|byte| *byte != 0) {
        return Err(AbiError::NotAnAddress);
    }
    <[u8; 20]>::try_from(address)
        .map(Wallet::from_bytes)
        .map_err(|_| AbiError::NotAnAddress)
}

/// An ABI `uint` word that fits a `u64`: a side, a count, an amount.
///
/// # Errors
///
/// [`AbiError::OutOfRange`] when any of the 24 bytes above the low 8 is non-zero.
pub fn small_uint(word: &Word) -> Result<u64, AbiError> {
    let (high, low) = word.split_at(24);
    if high.iter().any(|byte| *byte != 0) {
        return Err(AbiError::OutOfRange);
    }
    <[u8; 8]>::try_from(low)
        .map(u64::from_be_bytes)
        .map_err(|_| AbiError::OutOfRange)
}

/// An ABI `uint` word that fits a `usize`: an offset or a length.
fn small_usize(word: &Word) -> Result<usize, AbiError> {
    usize::try_from(small_uint(word)?).map_err(|_| AbiError::OutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMED: [Word; 16] = [
        ORDER_FILLED,
        ORDERS_MATCHED,
        FEE_CHARGED,
        TRANSFER_SINGLE,
        TRANSFER_BATCH,
        CTF_POSITION_SPLIT,
        CTF_POSITIONS_MERGE,
        CTF_PAYOUT_REDEMPTION,
        CTF_CONDITION_PREPARATION,
        CTF_CONDITION_RESOLUTION,
        V2_CONDITION_RESOLVED,
        V2_RESULT_REPORTED,
        V2_POSITIONS_SPLIT,
        V2_POSITIONS_MERGED,
        V2_POSITION_REDEEMED,
        V2_POSITION_CONVERTED,
    ];

    #[test]
    fn every_topic_constant_is_well_formed_and_distinct() {
        for (at, topic) in NAMED.iter().enumerate() {
            assert_ne!(*topic, [0; 32], "topic {at} did not parse");
            assert!(!NAMED[..at].contains(topic), "topic {at} repeats");
        }
        assert_eq!(ORDER_FILLED[..4], [0xd5, 0x43, 0xad, 0xfd]);
        assert_eq!(ORDER_FILLED[28..], [0xea, 0x84, 0xd8, 0xee]);
    }

    #[test]
    fn decoded_topics_map_back_to_themselves() {
        for topic in Topic::ALL {
            assert_eq!(Topic::of(&topic.topic0()), Some(topic));
        }
        assert_eq!(Topic::of(&ORDERS_MATCHED), None);
        assert_eq!(Topic::of(&[0; 32]), None);
    }

    #[test]
    fn malformed_hex_gives_zero() {
        assert_eq!(topic("d543"), [0; 32]);
        assert_eq!(
            topic("g543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee"),
            [0; 32]
        );
        assert_eq!(
            topic("D543ADFD945773F1A62F74F0EE55A5E3B9B1A28262980BA90B1A89F2EA84D8EE"),
            ORDER_FILLED
        );
    }

    fn word_of(value: u64) -> Word {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        word
    }

    fn data(words: &[Word]) -> Vec<u8> {
        words.concat()
    }

    #[test]
    fn words_are_bounds_checked() {
        assert_eq!(Words::new(&[0; 33]).unwrap_err(), AbiError::Ragged);
        let empty = Words::new(&[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.word(0), Err(AbiError::Missing { index: 0 }));
        assert_eq!(
            empty.word(usize::MAX),
            Err(AbiError::Missing { index: usize::MAX })
        );
        let bytes = data(&[word_of(7)]);
        let one = Words::new(&bytes).unwrap();
        assert_eq!(one.word(0), Ok(word_of(7)));
        assert_eq!(
            one.exactly(2).unwrap_err(),
            AbiError::WordCount {
                expected: 2,
                found: 1
            }
        );
    }

    /// The one array after a one-word head, with the end checked.
    fn one_array(bytes: &[u8]) -> Result<Vec<Word>, AbiError> {
        let mut tails = Words::new(bytes)?.tails(1);
        let array = tails.uint_array(0)?;
        tails.end()?;
        Ok(array)
    }

    #[test]
    fn arrays_decode_and_refuse_bad_offsets_and_lengths() {
        let bytes = data(&[word_of(32), word_of(2), word_of(5), word_of(6)]);
        assert_eq!(one_array(&bytes), Ok(vec![word_of(5), word_of(6)]));
        let empty = data(&[word_of(32), word_of(0)]);
        assert_eq!(one_array(&empty), Ok(vec![]));
        let cases = [
            data(&[word_of(33), word_of(0)]),
            data(&[word_of(64), word_of(0)]),
            data(&[word_of(32), word_of(2), word_of(5)]),
            data(&[word_of(32), word_of(u64::MAX)]),
            data(&[word_of(32), [0xff; 32]]),
            data(&[[0xff; 32]]),
            // An offset into the head, read as an empty array.
            data(&[word_of(0)]),
        ];
        for case in cases {
            assert_eq!(one_array(&case), Err(AbiError::BadArray));
        }
        assert_eq!(one_array(&[]), Err(AbiError::Missing { index: 0 }));
        let trailing = data(&[word_of(32), word_of(0), word_of(0)]);
        assert_eq!(
            one_array(&trailing),
            Err(AbiError::WordCount {
                expected: 2,
                found: 3
            })
        );
    }

    #[test]
    fn tails_follow_one_another_without_gaps_or_aliases() {
        let two = |words: &[Word]| {
            let bytes = data(words);
            let mut tails = Words::new(&bytes)?.tails(2);
            let first = tails.uint_array(0)?;
            let second = tails.uint_array(1)?;
            tails.end()?;
            Ok::<_, AbiError>((first, second))
        };
        assert_eq!(
            two(&[
                word_of(64),
                word_of(128),
                word_of(1),
                word_of(7),
                word_of(1),
                word_of(5)
            ]),
            Ok((vec![word_of(7)], vec![word_of(5)]))
        );
        // The second offset onto the first array, and onto a word inside it.
        assert_eq!(
            two(&[word_of(64), word_of(64), word_of(1), word_of(7)]),
            Err(AbiError::BadArray)
        );
        assert_eq!(
            two(&[word_of(64), word_of(96), word_of(1), word_of(0)]),
            Err(AbiError::BadArray)
        );
        // A word between the arrays.
        assert_eq!(
            two(&[
                word_of(64),
                word_of(160),
                word_of(1),
                word_of(7),
                word_of(0),
                word_of(1),
                word_of(5),
            ]),
            Err(AbiError::BadArray)
        );
        // A slot outside the head is never an offset.
        let bytes = data(&[word_of(32), word_of(0)]);
        assert_eq!(
            Words::new(&bytes).unwrap().tails(1).uint_array(1),
            Err(AbiError::BadArray)
        );
    }

    #[test]
    fn addresses_and_small_ints_refuse_padding() {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&[0xab; 20]);
        assert_eq!(address(&word), Ok(Wallet::from_bytes([0xab; 20])));
        word[11] = 1;
        assert_eq!(address(&word), Err(AbiError::NotAnAddress));
        assert_eq!(small_uint(&word_of(u64::MAX)), Ok(u64::MAX));
        let mut above = word_of(0);
        above[23] = 1;
        assert_eq!(small_uint(&above), Err(AbiError::OutOfRange));
    }
}
