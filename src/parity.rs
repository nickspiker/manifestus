//! Row and column parity over a grid of 4 KiB blocks: the geometry and the arithmetic, with no device and no vault in it.
//!
//! The grid is counted in positions on the media, so a block's row and column come from its position by a shift and a mask.
//! A ROW is 16 consecutive positions (64 KiB). A SPAN is 16 consecutive rows (256 positions, 1 MiB).
//!
//! ROW PARITY IS APPENDED, never rewritten (owner, 2026-12-28: a parity slot written again at every commit wears unevenly and is an overwrite in a log that has none).
//! Each commit writes its blocks and then one more block, chosen so that the row XORs to zero from its first position up to and including that block.
//! A row therefore reads content, parity, content, parity: every position written once, in order, and any parity block covers all of the row before it.
//! A row's last position holds content never: a row whose 15th position takes content has its parity at the 16th.
//! A one-block commit uses two positions, as two copies would; 15 blocks that fill a row use 16.
//!
//! COLUMN PARITY comes when the plow leaves a span: the span's last row is the XOR of the 15 rows above it, column by column, written once.
//! The span being written has its row parities alone; every span behind the plow has both.
//!
//! What it mends: the reader holds each block's hash (every block of the vault is named by a hash in its parent), so a block that fails its hash is a known loss.
//! No position says of itself that it is parity, so [`mend`] tries each later position of the row as the one that closes it, then the column, then either with one other block made again first, and takes a candidate only when the reader's hash check says so.
//! What it does not mend: a span that has lost more than its geometry carries, and the loss of the whole device (only a second copy survives that).

use alloc::vec::Vec;
use crate::block::{Block, ZERO_BLOCK};
use crate::error::{Error, Result};

/// Positions in a row, as a power of two: 16.
pub const ROW_LOG2: u32 = 4;
/// Rows in a span, as a power of two: 16.
pub const SPAN_ROWS_LOG2: u32 = 4;
/// Positions in a row.
pub const ROW: u64 = 1 << ROW_LOG2;
/// Rows in a span.
pub const SPAN_ROWS: u64 = 1 << SPAN_ROWS_LOG2;
/// Positions in a span.
pub const SPAN: u64 = 1 << (ROW_LOG2 + SPAN_ROWS_LOG2);
/// The most positions of a span that hold content: 15 of a row's 16 (commits that fill their rows) in 15 of its 16 rows.
pub const SPAN_CONTENT_MOST: u64 = (ROW - 1) * (SPAN_ROWS - 1);

/// The column of a position: its place in its row.
pub const fn column(pos: u64) -> u64 {
    pos & (ROW - 1)
}

/// The row of a position within its span.
pub const fn row(pos: u64) -> u64 {
    (pos >> ROW_LOG2) & (SPAN_ROWS - 1)
}

/// The first position of the span holding `pos`.
pub const fn span_start(pos: u64) -> u64 {
    pos & !(SPAN - 1)
}

/// The first position of the row holding `pos`.
pub const fn row_start(pos: u64) -> u64 {
    pos & !(ROW - 1)
}

/// Whether a position takes no content: the last of a row (a parity's alone), or any of a span's last row (the column parities).
pub const fn is_reserved(pos: u64) -> bool {
    column(pos) == ROW - 1 || row(pos) == SPAN_ROWS - 1
}

/// The position holding the XOR of the column of `pos` within its span.
pub const fn column_parity(pos: u64) -> u64 {
    pos | ((SPAN_ROWS - 1) << ROW_LOG2)
}

/// The 16 positions of the row of `pos`, in order.
pub fn row_of(pos: u64) -> impl Iterator<Item = u64> {
    let start = row_start(pos);
    (0..ROW).map(move |c| start + c)
}

/// The 16 positions of the column of `pos` within its span, its parity last.
pub fn column_of(pos: u64) -> impl Iterator<Item = u64> {
    let start = span_start(pos) + column(pos);
    (0..SPAN_ROWS).map(move |r| start + (r << ROW_LOG2))
}

/// `acc ^= b`, the whole block.
pub fn xor_into(acc: &mut Block, b: &Block) {
    for (a, b) in acc.iter_mut().zip(b.iter()) {
        *a ^= *b;
    }
}

/// The XOR of `blocks`.
pub fn parity_of<'a>(blocks: impl IntoIterator<Item = &'a Block>) -> Block {
    let mut p = ZERO_BLOCK;
    for b in blocks {
        xor_into(&mut p, b);
    }
    p
}

/// The writer's side: the parities of the row and the span at the plow, kept as the XOR of what has been written there.
///
/// The caller appends content in order at positions that are not reserved ([`is_reserved`]) and tells the weaver of each ([`Self::wrote`]); the weaver answers with the parity blocks to write and where.
/// It holds 17 blocks (68 KiB): the row so far, and each column of the span so far.
pub struct Weaver {
    /// The XOR of the row at the plow, from its first position to the last one written.
    row: Block,
    /// Whether content has gone into the row since its last parity.
    row_open: bool,
    /// The XOR of each column of the span at the plow, over the positions written this time around.
    cols: Vec<Block>,
    /// The first position of the span `cols` is of; none before the first write and after a seal.
    span: Option<u64>,
}

impl Default for Weaver {
    fn default() -> Self {
        Self::new()
    }
}

impl Weaver {
    /// A weaver at the first position of a span, or one to be primed ([`Self::prime`]).
    pub fn new() -> Self {
        Self { row: ZERO_BLOCK, row_open: false, cols: alloc::vec![ZERO_BLOCK; ROW as usize], span: None }
    }

    /// Whether the weaver holds the columns of the span `plow` lies in, so content may go on at `plow`: true at a span's first position, where there is nothing to hold.
    pub fn ready_at(&self, plow: u64) -> bool {
        self.span == Some(span_start(plow)) || plow == span_start(plow)
    }

    /// The weaver brought to a plow that lies within a span (an open, a commit taken back, an older generation restored): the columns made again from what the span holds below `plow`, each position read by `read`.
    /// The row starts closed: a committed plow stands at a row's first position or just after a parity, so the row XORs to zero below it.
    /// At most 240 blocks are read (a span less its last row).
    /// The answer is whether the rows read hold their parity: false says a block below the plow is not what was written, in a span that has no column parity yet to say which (each is still mended from its row at its read, by its hash).
    pub fn prime<R: FnMut(u64, &mut Block) -> Result<()>>(&mut self, plow: u64, mut read: R) -> Result<bool> {
        self.row = ZERO_BLOCK;
        self.row_open = false;
        for c in self.cols.iter_mut() {
            *c = ZERO_BLOCK;
        }
        self.span = Some(span_start(plow));
        let mut buf = ZERO_BLOCK;
        // The rows checked as they are read: a whole row XORs to zero up to its 15th position or its 16th, and the plow's own row up to the plow.
        let (mut holds, mut row) = (true, ZERO_BLOCK);
        for pos in span_start(plow)..plow {
            read(pos, &mut buf)?;
            xor_into(&mut self.cols[column(pos) as usize], &buf);
            if column(pos) == ROW - 1 {
                holds &= row == ZERO_BLOCK || row == buf;
                row = ZERO_BLOCK;
            } else {
                xor_into(&mut row, &buf);
            }
        }
        Ok(holds && row == ZERO_BLOCK)
    }

    /// Content written at `pos`. Where that fills the row to its 15th position the row's parity is the answer, to be written at the 16th.
    /// PANICS where `pos` is reserved or the weaver is of another span: both are the caller's append gone wrong, and a parity made from them would be a wrong one written to the media.
    pub fn wrote(&mut self, pos: u64, b: &Block) -> Option<(u64, Block)> {
        assert!(!is_reserved(pos), "content at the reserved position {pos}");
        if pos == span_start(pos) {
            *self = Self::new();
            self.span = Some(pos);
        }
        assert!(self.span == Some(span_start(pos)), "the weaver is not of the span of position {pos}");
        xor_into(&mut self.row, b);
        xor_into(&mut self.cols[column(pos) as usize], b);
        self.row_open = true;
        if column(pos) == ROW - 2 {
            return Some(self.parity_at(pos + 1));
        }
        None
    }

    /// The row's parity as it stands, to be written at `at`; the row XORs to zero up to it.
    fn parity_at(&mut self, at: u64) -> (u64, Block) {
        let p = self.row;
        xor_into(&mut self.cols[column(at) as usize], &p);
        self.row = ZERO_BLOCK;
        self.row_open = false;
        (at, p)
    }

    /// A commit's end with the plow at `plow`: the parity of the row's content since its last parity, to be written at `plow`, which then moves one on. None where the row holds nothing since its last parity.
    pub fn close(&mut self, plow: u64) -> Option<(u64, Block)> {
        if !self.row_open {
            return None;
        }
        Some(self.parity_at(plow))
    }

    /// The plow leaving its span: the span's last row, the XOR of each column over the rows above, to be written at these 16 positions. The weaver is then of no span.
    /// The last of them is the XOR of the 15 before it, so the last row XORs to zero as a row.
    /// It is not taken from the 16th column: a row closed at its 15th position leaves in its 16th what an earlier pass wrote, which a weaver made again from the media ([`Self::prime`]) would have read into that column and one that wrote the span whole would not.
    pub fn seal(&mut self) -> Vec<(u64, Block)> {
        let start = self.span.take().expect("a seal with no span begun") + ((SPAN_ROWS - 1) << ROW_LOG2);
        let mut corner = ZERO_BLOCK;
        for c in &self.cols[..ROW as usize - 1] {
            xor_into(&mut corner, c);
        }
        self.cols[ROW as usize - 1] = corner;
        let out = self.cols.iter().enumerate().map(|(c, b)| (start + c as u64, *b)).collect();
        *self = Self::new();
        out
    }
}

/// How [`mend`] made a block again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mended {
    /// From its row, closed by the parity at this position.
    Row(u64),
    /// From the other 15 of its column.
    Column,
    /// From its row, with the block at this position of the row made again from that block's column first.
    RowThenColumn(u64),
    /// From its column, with the block at this position of the column made again from that block's row first.
    ColumnThenRow(u64),
}

/// A line of the grid read whole, each position's block or its failure to be read.
fn read_line<R: FnMut(u64, &mut Block) -> Result<()>>(line: impl Iterator<Item = u64>, read: &mut R) -> Vec<(u64, Option<Block>)> {
    line.map(|p| {
        let mut b = ZERO_BLOCK;
        let got = read(p, &mut b).is_ok();
        (p, got.then_some(b))
    })
    .collect()
}

/// Every candidate for the block at `pos` its row gives: for each later position of the row, the XOR of the row from its first position up to that one, leaving `pos` out, which is the block if that position closes the row.
/// `stand_in` is taken for one position of the row where given. The candidates end at the first position that cannot be read: the XOR beyond it is not known.
fn row_candidates(pos: u64, held: &[(u64, Option<Block>)], stand_in: Option<(u64, &Block)>, mut each: impl FnMut(u64, &Block) -> bool) -> bool {
    let mut x = ZERO_BLOCK;
    for (p, b) in held {
        if *p == pos {
            continue;
        }
        match (stand_in, b) {
            (Some((at, s)), _) if at == *p => xor_into(&mut x, s),
            (_, Some(b)) => xor_into(&mut x, b),
            (_, None) => return false,
        }
        if *p > pos && each(*p, &x) {
            return true;
        }
    }
    false
}

/// The XOR of a column read whole, leaving out `pos` and `also`; none where another of its positions cannot be read.
fn column_less(held: &[(u64, Option<Block>)], pos: u64, also: Option<u64>) -> Option<Block> {
    let mut x = ZERO_BLOCK;
    for (p, b) in held {
        if *p == pos || Some(*p) == also {
            continue;
        }
        xor_into(&mut x, b.as_ref()?);
    }
    Some(x)
}

/// The block at `pos` made again from its span's parity, for a reader whose copy failed its hash.
/// `read` reads a position of the media; `holds` is the reader's check that a candidate is the block it wants (its hash against the one the block's parent names).
/// Tried in order of cost: the row (15 reads, a check for each later position), the column (15 more reads, of use once the span's last row is written), then each other block of the row made again from its own column and the row tried with it, then each other block of the column made again from its own row and the column tried with it.
/// A candidate is taken only when `holds` says so, so a row not yet closed, a column not yet written and a position holding what an earlier pass of the plow left all make candidates that are refused, and never a wrong block.
/// A position that cannot be read is one more lost block.
/// `Err(Corrupt)` when no try holds: the span has lost more than its parity carries.
pub fn mend<R: FnMut(u64, &mut Block) -> Result<()>, H: Fn(&Block) -> bool>(pos: u64, mut read: R, holds: H) -> Result<(Block, Mended)> {
    let row_held = read_line(row_of(pos), &mut read);
    let mut found: Option<(Block, Mended)> = None;
    row_candidates(pos, &row_held, None, |closed_by, c| {
        if holds(c) {
            found = Some((*c, Mended::Row(closed_by)));
        }
        found.is_some()
    });
    if let Some(f) = found {
        return Ok(f);
    }
    let col_held = read_line(column_of(pos), &mut read);
    if let Some(c) = column_less(&col_held, pos, None) {
        if holds(&c) {
            return Ok((c, Mended::Column));
        }
    }
    for other in row_of(pos).filter(|&p| p != pos) {
        let others_col = read_line(column_of(other), &mut read);
        let Some(stand_in) = column_less(&others_col, other, None) else { continue };
        row_candidates(pos, &row_held, Some((other, &stand_in)), |_, c| {
            if holds(c) {
                found = Some((*c, Mended::RowThenColumn(other)));
            }
            found.is_some()
        });
        if let Some(f) = found {
            return Ok(f);
        }
    }
    for other in column_of(pos).filter(|&p| p != pos) {
        let Some(rest) = column_less(&col_held, pos, Some(other)) else { continue };
        let others_row = read_line(row_of(other), &mut read);
        row_candidates(other, &others_row, None, |_, stand_in| {
            let mut c = rest;
            xor_into(&mut c, stand_in);
            if holds(&c) {
                found = Some((c, Mended::ColumnThenRow(other)));
            }
            found.is_some()
        });
        if let Some(f) = found {
            return Ok(f);
        }
    }
    Err(Error::Corrupt(alloc::format!("the block at position {pos} failed its hash and its span's parity does not make it again")))
}

/// What [`scrub_span`] found in a span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scrubbed {
    /// Every row XORs to zero up to its last parity and every column over its 16 rows.
    Clean,
    /// The span was brought back to that by writing these blocks, as (position within the span, block): a lost block found where a row and a column that do not check cross and made again from its column, a row's last parity made again from its row, and the span's last row written where it was not the XOR of the rows above (a span the plow left without sealing).
    Mended(Vec<(u64, Block)>),
    /// The span does not check and its parity does not say which blocks are at fault: more is lost in it than a row and a column can place. Nothing is to be written; its live blocks are still mended one by one at their reads, by their hashes, where the parity that is left carries them.
    Unplaced,
}

/// A span checked against its own parity with no hash, for what no reader checks: the parity blocks themselves, and blocks nothing names any more, whose loss would otherwise sit unseen until the live block beside it is lost too.
/// `span` is the span's 256 blocks as the media holds them, of a span the plow has left (a span being written has no last row yet, and is not to be given here).
/// A row checks when it XORs to zero up to its 15th or its 16th position, a column of the first 15 when it XORs to zero over its 16 rows.
/// A block lost at a position of content shows as its row and its column both failing by the same difference, and is made again from the column; the answer is given only where every row and column checks once the blocks are written, so a guess that mends one line and not the other is never written.
pub fn scrub_span(span: &[Block]) -> Scrubbed {
    assert!(span.len() as u64 == SPAN, "a span is {SPAN} blocks");
    let mut held: Vec<Block> = span.to_vec();
    let at = |r: u64, c: u64| ((r << ROW_LOG2) + c) as usize;
    // A row's XOR up to its 15th position, and whether it checks there or with its 16th.
    let row_state = |held: &[Block], r: u64| -> (Block, bool) {
        let mut x = ZERO_BLOCK;
        for c in 0..ROW - 1 {
            xor_into(&mut x, &held[at(r, c)]);
        }
        let ok = x == ZERO_BLOCK || x == held[at(r, ROW - 1)];
        (x, ok)
    };
    let col_state = |held: &[Block], c: u64| -> Block {
        let mut x = ZERO_BLOCK;
        for r in 0..SPAN_ROWS {
            xor_into(&mut x, &held[at(r, c)]);
        }
        x
    };
    let mut writes: Vec<u64> = Vec::new();
    for r in 0..SPAN_ROWS - 1 {
        let (x, ok) = row_state(&held, r);
        if ok {
            continue;
        }
        // The columns that fail by the very difference this row fails by: the block where they cross is the one lost.
        // A row closed at its 15th position fails by `x`; one closed at its 16th by `x` and that parity together.
        let mut with_16th = x;
        xor_into(&mut with_16th, &held[at(r, ROW - 1)]);
        let crossing: Vec<u64> = (0..ROW - 1).filter(|&c| {
            let s = col_state(&held, c);
            s != ZERO_BLOCK && (s == x || s == with_16th)
        }).collect();
        match crossing[..] {
            [c] => {
                let s = col_state(&held, c);
                xor_into(&mut held[at(r, c)], &s);
                writes.push(at(r, c) as u64);
            }
            // No column fails with it: the loss is in the row's 16th position, a parity no column of content covers, made again as the XOR of the 15 before it.
            [] if (0..ROW - 1).all(|c| col_state(&held, c) == ZERO_BLOCK) => {
                held[at(r, ROW - 1)] = x;
                writes.push(at(r, ROW - 1) as u64);
            }
            _ => return Scrubbed::Unplaced,
        }
    }
    // Every row checks now. Columns that do not, or a last row that does not XOR to zero, are the span's last row not being the XOR of the rows above: written so, with its 16th position the XOR of its first 15.
    // The last row checks as a row when all 16 of it XOR to zero: its 16th position is the XOR of its first 15.
    let last_row = |held: &[Block]| -> bool {
        let mut x = ZERO_BLOCK;
        for c in 0..ROW {
            xor_into(&mut x, &held[at(SPAN_ROWS - 1, c)]);
        }
        x == ZERO_BLOCK
    };
    if (0..ROW - 1).any(|c| col_state(&held, c) != ZERO_BLOCK) || !last_row(&held) {
        let last = SPAN_ROWS - 1;
        let mut corner = ZERO_BLOCK;
        for c in 0..ROW - 1 {
            let mut x = ZERO_BLOCK;
            for r in 0..last {
                xor_into(&mut x, &held[at(r, c)]);
            }
            xor_into(&mut corner, &x);
            if held[at(last, c)] != x {
                held[at(last, c)] = x;
                writes.push(at(last, c) as u64);
            }
        }
        if held[at(last, ROW - 1)] != corner {
            held[at(last, ROW - 1)] = corner;
            writes.push(at(last, ROW - 1) as u64);
        }
    }
    let whole = (0..SPAN_ROWS - 1).all(|r| row_state(&held, r).1) && (0..ROW - 1).all(|c| col_state(&held, c) == ZERO_BLOCK) && last_row(&held);
    if !whole {
        return Scrubbed::Unplaced;
    }
    if writes.is_empty() {
        return Scrubbed::Clean;
    }
    writes.sort_unstable();
    writes.dedup();
    Scrubbed::Mended(writes.into_iter().map(|p| (p, held[p as usize])).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block of content no other position holds.
    fn content(seed: u64, pos: u64) -> Block {
        let mut b = ZERO_BLOCK;
        let mut h = blake3::Hasher::new();
        h.update(&seed.to_le_bytes());
        h.update(&pos.to_le_bytes());
        h.finalize_xof().fill(&mut b);
        b
    }

    /// Media written thru a weaver as a tract would: commits of the sizes `sizes` gives in turn, each closed, spans sealed as the plow leaves them. Positions never written hold `stale`.
    /// Returns the media, the positions holding content, and the plow.
    fn written(seed: u64, spans: u64, sizes: &[u64], stale: u8) -> (Vec<Block>, Vec<u64>, u64) {
        let mut media = alloc::vec![[stale; crate::BLOCK]; (spans * SPAN) as usize];
        let (mut w, mut plow, mut held, mut turn) = (Weaver::new(), 0u64, Vec::new(), 0usize);
        let step = |plow: &mut u64, w: &mut Weaver, media: &mut Vec<Block>| {
            while *plow < spans * SPAN && is_reserved(*plow) {
                if row(*plow) == SPAN_ROWS - 1 {
                    for (p, b) in w.seal() {
                        media[p as usize] = b;
                    }
                    *plow = span_start(*plow) + SPAN;
                } else {
                    *plow += 1;
                }
            }
        };
        'commits: loop {
            for _ in 0..sizes[turn % sizes.len()] {
                step(&mut plow, &mut w, &mut media);
                if plow >= spans * SPAN {
                    break 'commits;
                }
                let b = content(seed, plow);
                media[plow as usize] = b;
                held.push(plow);
                if let Some((p, parity)) = w.wrote(plow, &b) {
                    media[p as usize] = parity;
                    plow = p;
                }
                plow += 1;
            }
            if let Some((p, parity)) = w.close(plow) {
                media[p as usize] = parity;
                plow = p + 1;
            }
            step(&mut plow, &mut w, &mut media);
            if plow >= spans * SPAN {
                break;
            }
            turn += 1;
        }
        (media, held, plow)
    }

    fn mend_in(media: &[Block], pos: u64, want: &Block) -> Result<(Block, Mended)> {
        let hash = blake3::hash(want);
        mend(
            pos,
            |p, b| {
                *b = media[p as usize];
                Ok(())
            },
            |b| blake3::hash(b) == hash,
        )
    }

    #[test]
    fn the_geometry_is_a_shift_and_a_mask() {
        assert_eq!((ROW, SPAN, SPAN_CONTENT_MOST), (16, 256, 225));
        let pos = 3 * SPAN + (5 << ROW_LOG2) + 7;
        assert_eq!((row(pos), column(pos), span_start(pos), row_start(pos)), (5, 7, 3 * SPAN, 3 * SPAN + 80));
        assert_eq!(column_parity(pos), 3 * SPAN + 240 + 7);
        assert_eq!(column_of(pos).last(), Some(column_parity(pos)));
        assert!(row_of(pos).any(|p| p == pos) && column_of(pos).any(|p| p == pos));
        assert_eq!((0..SPAN).filter(|&p| !is_reserved(p)).count() as u64, 14 * 15 + 15);
    }

    /// Every row of a written span XORs to zero over what was written in it, and so does every column once the span is sealed, whatever the commits' sizes.
    #[test]
    fn every_line_of_a_sealed_span_xors_to_zero() {
        for sizes in [&[1u64][..], &[3, 5], &[14], &[15], &[40, 1, 2], &[7, 1, 1, 30]] {
            let (media, _, _) = written(0, 2, sizes, 0);
            for r in 0..2 * SPAN_ROWS {
                assert_eq!(parity_of(row_of(r << ROW_LOG2).map(|p| &media[p as usize])), ZERO_BLOCK, "row {r} of commits {sizes:?}");
            }
            for c in 0..ROW {
                assert_eq!(parity_of(column_of(c).map(|p| &media[p as usize])), ZERO_BLOCK, "column {c} of commits {sizes:?}");
            }
        }
    }

    /// What a row holds by the size of the commits: one-block commits put 8 blocks of content in its 16 positions (two positions each, as two copies would), commits of 3 put 12, commits of 14 put 14, and commits that fill rows put 15.
    #[test]
    fn what_a_commit_costs_in_positions() {
        let content_in = |sizes: &[u64]| written(1, 4, sizes, 0).1.len() as u64;
        let rows = 4 * (SPAN_ROWS - 1);
        assert_eq!(content_in(&[1]), rows * 8);
        assert_eq!(content_in(&[3]), rows * 12);
        assert_eq!(content_in(&[14]), rows * 14);
        assert_eq!(content_in(&[1000]), rows * 15);
        assert_eq!(rows * 15, 4 * SPAN_CONTENT_MOST);
    }

    /// One lost block comes back from its row at every content position, with stale blocks in the positions never written.
    #[test]
    fn one_lost_block_comes_back_from_its_row() {
        for sizes in [&[1u64][..], &[3, 5], &[14], &[40, 1, 2]] {
            let (good, held, _) = written(2, 2, sizes, 0x5A);
            for &pos in &held {
                let mut media = good.clone();
                media[pos as usize] = [0xA5; crate::BLOCK];
                let (b, how) = mend_in(&media, pos, &good[pos as usize]).unwrap();
                assert!(b == good[pos as usize] && matches!(how, Mended::Row(_)), "position {pos} of commits {sizes:?}: {how:?}");
            }
        }
    }

    /// A block is closed by the first parity after it: the commit's own.
    #[test]
    fn a_block_is_mended_by_its_own_commits_parity() {
        let (good, held, _) = written(3, 1, &[3, 5], 0);
        assert_eq!(&held[..8], &[0, 1, 2, 4, 5, 6, 7, 8]);
        let mut media = good.clone();
        media[1] = ZERO_BLOCK;
        assert_eq!(mend_in(&media, 1, &good[1]).unwrap().1, Mended::Row(3));
        let mut media = good.clone();
        media[6] = ZERO_BLOCK;
        assert_eq!(mend_in(&media, 6, &good[6]).unwrap().1, Mended::Row(9));
    }

    /// A whole row lost (16 positions in a run) in a sealed span: every block of it comes back from its column.
    #[test]
    fn a_whole_row_lost_comes_back_from_the_columns() {
        let (good, held, _) = written(4, 2, &[5, 2, 9], 0);
        let lost: Vec<u64> = row_of(7 << ROW_LOG2).collect();
        let mut media = good.clone();
        for &p in &lost {
            media[p as usize] = [0x11; crate::BLOCK];
        }
        for &p in lost.iter().filter(|p| held.contains(p)) {
            let (b, how) = mend_in(&media, p, &good[p as usize]).unwrap();
            assert!(b == good[p as usize] && how == Mended::Column, "position {p}: {how:?}");
        }
    }

    /// Two lost under one parity in a sealed span come back from their columns; in the span at the plow, whose last row is not written, they are refused.
    #[test]
    fn two_lost_under_one_parity_need_the_column() {
        let (good, _, _) = written(5, 2, &[14], 0);
        let (x, y) = ((4 << ROW_LOG2) + 2, (4 << ROW_LOG2) + 9);
        let mut media = good.clone();
        (media[x as usize], media[y as usize]) = (ZERO_BLOCK, ZERO_BLOCK);
        assert_eq!(mend_in(&media, x, &good[x as usize]).unwrap().1, Mended::Column);
        assert_eq!(mend_in(&media, y, &good[y as usize]).unwrap().1, Mended::Column);
        // The same loss with the span's last row holding what an earlier pass left.
        for p in column_of(SPAN - ROW).last().unwrap()..SPAN {
            media[p as usize] = [0x77; crate::BLOCK];
        }
        assert!(matches!(mend_in(&media, x, &good[x as usize]), Err(Error::Corrupt(_))));
    }

    /// Three lost in an L: the corner block has a second loss under its parity and in its column, and comes back once one of the two others is made again first.
    #[test]
    fn an_l_of_three_comes_back_by_making_another_first() {
        let (good, _, _) = written(6, 1, &[14], 0);
        let (corner, in_row, in_col) = ((2 << ROW_LOG2) + 3, (2 << ROW_LOG2) + 11, (9 << ROW_LOG2) + 3);
        let mut media = good.clone();
        for p in [corner, in_row, in_col] {
            media[p as usize] = ZERO_BLOCK;
        }
        let (b, how) = mend_in(&media, corner, &good[corner as usize]).unwrap();
        assert_eq!(b, good[corner as usize]);
        assert_eq!(how, Mended::RowThenColumn(in_row));
        // The column way round: the second loss of the row at a position whose own column has lost one more.
        let mut media = good.clone();
        let blocks_col = (12 << ROW_LOG2) + 11;
        for p in [corner, in_row, blocks_col] {
            media[p as usize] = ZERO_BLOCK;
        }
        let (b, how) = mend_in(&media, corner, &good[corner as usize]).unwrap();
        assert_eq!(b, good[corner as usize]);
        assert_eq!(how, Mended::Column);
    }

    /// Four lost at the corners of a rectangle is the least loss the geometry does not carry: it is refused, and no wrong block is given.
    #[test]
    fn four_at_a_rectangles_corners_are_refused() {
        let (good, _, _) = written(7, 1, &[14], 0);
        let lost = [(1 << ROW_LOG2) + 2, (1 << ROW_LOG2) + 6, (8 << ROW_LOG2) + 2, (8 << ROW_LOG2) + 6];
        let mut media = good.clone();
        for p in lost {
            media[p as usize] = ZERO_BLOCK;
        }
        for p in lost {
            assert!(matches!(mend_in(&media, p, &good[p as usize]), Err(Error::Corrupt(_))), "position {p}");
        }
    }

    /// A commit cut short: its blocks are on the media and its parity is not. The blocks of the commits before it in the row are still closed by their own parities, and the cut commit's block is refused.
    #[test]
    fn a_commit_cut_short_leaves_the_row_before_it_covered() {
        let mut media = alloc::vec![[0x33u8; crate::BLOCK]; SPAN as usize];
        let mut w = Weaver::new();
        for pos in 0..3u64 {
            media[pos as usize] = content(8, pos);
            assert!(w.wrote(pos, &media[pos as usize]).is_none());
        }
        let (p, parity) = w.close(3).unwrap();
        media[p as usize] = parity;
        // The next commit's two blocks land and the power goes before its parity.
        for pos in 4..6u64 {
            media[pos as usize] = content(8, pos);
            w.wrote(pos, &media[pos as usize]);
        }
        let good = media.clone();
        media[1] = ZERO_BLOCK;
        assert_eq!(mend_in(&media, 1, &good[1]).unwrap().1, Mended::Row(3));
        let mut media = good.clone();
        media[4] = ZERO_BLOCK;
        assert!(matches!(mend_in(&media, 4, &good[4]), Err(Error::Corrupt(_))));
    }

    /// A weaver primed at a plow within a span (an open after a stop) carries on as the one that never stopped: the same parities, the same sealed row.
    #[test]
    fn a_primed_weaver_carries_on_as_one_that_never_stopped() {
        let (whole, _, _) = written(9, 1, &[5], 0);
        // The same writes, stopped after the fourth commit and carried on by a new weaver primed from the media.
        let mut media = alloc::vec![ZERO_BLOCK; SPAN as usize];
        let (mut w, mut plow) = (Weaver::new(), 0u64);
        let commit = |w: &mut Weaver, plow: &mut u64, media: &mut Vec<Block>| -> bool {
            for _ in 0..5 {
                while is_reserved(*plow) {
                    if row(*plow) == SPAN_ROWS - 1 {
                        for (p, b) in w.seal() {
                            media[p as usize] = b;
                        }
                        return false;
                    }
                    *plow += 1;
                }
                let b = content(9, *plow);
                media[*plow as usize] = b;
                if let Some((p, parity)) = w.wrote(*plow, &b) {
                    media[p as usize] = parity;
                    *plow = p;
                }
                *plow += 1;
            }
            if let Some((p, parity)) = w.close(*plow) {
                media[p as usize] = parity;
                *plow = p + 1;
            }
            true
        };
        for _ in 0..4 {
            assert!(commit(&mut w, &mut plow, &mut media));
        }
        let mut w = Weaver::new();
        assert!(!w.ready_at(plow));
        let held = media.clone();
        w.prime(plow, |p, b| {
            *b = held[p as usize];
            Ok(())
        })
        .unwrap();
        assert!(w.ready_at(plow));
        while commit(&mut w, &mut plow, &mut media) {}
        assert!(media == whole);
    }

    /// A position that cannot be read is one more lost block: the row's candidates end there and the column makes the block.
    #[test]
    fn an_unreadable_position_is_a_lost_block() {
        let (good, _, _) = written(10, 1, &[14], 0);
        let (pos, dead) = ((6 << ROW_LOG2) + 1, (6 << ROW_LOG2) + 4);
        let hash = blake3::hash(&good[pos as usize]);
        let got = mend(
            pos,
            |p, b| {
                if p == dead {
                    return Err(Error::Corrupt("unreadable".into()));
                }
                *b = good[p as usize];
                Ok(())
            },
            |b| blake3::hash(b) == hash,
        );
        assert_eq!(got.unwrap().1, Mended::Column);
    }

    fn scrubbed_to(media: &[Block], good: &[Block]) -> Vec<u64> {
        match scrub_span(media) {
            Scrubbed::Mended(writes) => {
                let mut after = media.to_vec();
                for (p, b) in &writes {
                    after[*p as usize] = *b;
                }
                assert!(after == good, "the span is what it was");
                writes.into_iter().map(|(p, _)| p).collect()
            }
            other => panic!("not mended: {:?}", matches!(other, Scrubbed::Clean)),
        }
    }

    /// A sealed span checks clean; one lost block at any position, content, parity or stale, is placed with no hash and made again; the span's last row unwritten is written.
    #[test]
    fn a_scrub_places_one_lost_block_with_no_hash() {
        for sizes in [&[3u64, 5][..], &[14], &[1], &[40, 1, 2]] {
            let (good, _, _) = written(11, 1, sizes, 0);
            assert_eq!(scrub_span(&good), Scrubbed::Clean, "commits {sizes:?}");
            for pos in 0..SPAN {
                let mut media = good.clone();
                media[pos as usize] = [0x9E; crate::BLOCK];
                // A row's 16th position that the row does not use (its parity at the 15th) holds what an earlier pass left, and nothing covers it: changing it changes nothing that is checked.
                if scrub_span(&media) == Scrubbed::Clean {
                    assert!(column(pos) == ROW - 1 && row(pos) != SPAN_ROWS - 1, "position {pos} of commits {sizes:?} is covered");
                    continue;
                }
                assert_eq!(scrubbed_to(&media, &good), alloc::vec![pos], "position {pos} of commits {sizes:?}");
            }
        }
    }

    /// A span the plow left without sealing (its last row holds what an earlier pass left) has that row written; with a block lost as well its parity cannot place it, and nothing is written.
    #[test]
    fn a_scrub_seals_a_span_left_unsealed() {
        let (good, _, _) = written(12, 1, &[6, 2], 0);
        let mut media = good.clone();
        for p in (SPAN - ROW)..SPAN {
            media[p as usize] = [0x44; crate::BLOCK];
        }
        assert_eq!(scrubbed_to(&media, &good).len() as u64, ROW);
        media[37] = ZERO_BLOCK;
        assert_eq!(scrub_span(&media), Scrubbed::Unplaced);
    }

    /// Two lost in one row and two in one column are placed and made again; four at a rectangle's corners are not, and nothing is written.
    #[test]
    fn a_scrub_writes_nothing_it_cannot_place() {
        let (good, _, _) = written(13, 1, &[14], 0);
        let mut media = good.clone();
        for p in [(3 << ROW_LOG2) + 2, (3 << ROW_LOG2) + 9] {
            media[p as usize] = ZERO_BLOCK;
        }
        assert_eq!(scrub_span(&media), Scrubbed::Unplaced, "two under one parity: the row fails by both at once and no column fails by that");
        let mut media = good.clone();
        for p in [(3 << ROW_LOG2) + 2, (8 << ROW_LOG2) + 2] {
            media[p as usize] = ZERO_BLOCK;
        }
        assert_eq!(scrub_span(&media), Scrubbed::Unplaced, "two in one column: the column fails by both at once");
        let mut media = good.clone();
        for p in [(3 << ROW_LOG2) + 2, (8 << ROW_LOG2) + 9] {
            media[p as usize] = ZERO_BLOCK;
        }
        let mut at = scrubbed_to(&media, &good);
        at.sort_unstable();
        assert_eq!(at, alloc::vec![(3 << ROW_LOG2) + 2, (8 << ROW_LOG2) + 9], "two in different rows and columns are each placed");
    }
}
