//! Row and column parity over a grid of 4 KiB blocks: the geometry and the arithmetic, with no device and no vault in it.
//!
//! The grid is counted in positions on the media, so a block's row, its column and both of its parity blocks come from its position by a shift and a mask.
//! A ROW is 16 consecutive positions (64 KiB): 15 blocks of content and, last, the XOR of them.
//! A SPAN is 16 consecutive rows (256 positions, 1 MiB): 15 rows of content and, last, a row that is the XOR of the 15 above it, column by column.
//! The span's last position is the XOR of its parity row, and so of its parity column too.
//! Of a span's 256 positions 225 hold content: 1.138 blocks on the media for each block of content.
//!
//! Parity is the XOR of what the positions HOLD, dead blocks included: a position's content takes part whether or not anything names it, so nothing in a row is erased or rewritten without its parities being brought along.
//!
//! What it mends: the reader holds each block's hash (every block of the vault is named by a hash in its parent), so a block that fails its hash is a known loss, and [`mend`] makes it again from its row, from its column, or from either with one other block made again first.
//! What it does not mend: a span that has lost more than its geometry carries, and the loss of the whole device (only a second copy survives that).

use crate::block::{Block, ZERO_BLOCK};
use crate::error::{Error, Result};

/// Positions in a row, as a power of two: 16.
pub const ROW_LOG2: u32 = 4;
/// Rows in a span, as a power of two: 16.
pub const SPAN_ROWS_LOG2: u32 = 4;
/// Positions in a row.
pub const ROW: u64 = 1 << ROW_LOG2;
/// Positions in a span.
pub const SPAN: u64 = 1 << (ROW_LOG2 + SPAN_ROWS_LOG2);
/// Positions of a span that hold content.
pub const SPAN_CONTENT: u64 = (ROW - 1) * ((1 << SPAN_ROWS_LOG2) - 1);

/// The column of a position: its place in its row.
pub const fn column(pos: u64) -> u64 {
    pos & (ROW - 1)
}

/// The row of a position within its span.
pub const fn row(pos: u64) -> u64 {
    (pos >> ROW_LOG2) & ((1 << SPAN_ROWS_LOG2) - 1)
}

/// The first position of the span holding `pos`.
pub const fn span_start(pos: u64) -> u64 {
    pos & !(SPAN - 1)
}

/// The first position of the row holding `pos`.
pub const fn row_start(pos: u64) -> u64 {
    pos & !(ROW - 1)
}

/// Whether a position holds parity and no content: the last of a row, or any of a span's last row.
pub const fn is_parity(pos: u64) -> bool {
    column(pos) == ROW - 1 || row(pos) == (1 << SPAN_ROWS_LOG2) - 1
}

/// The position holding the XOR of the row of `pos`.
pub const fn row_parity(pos: u64) -> u64 {
    pos | (ROW - 1)
}

/// The position holding the XOR of the column of `pos` within its span.
pub const fn column_parity(pos: u64) -> u64 {
    pos | (((1 << SPAN_ROWS_LOG2) - 1) << ROW_LOG2)
}

/// The 16 positions of the row of `pos`, its parity last.
pub fn row_of(pos: u64) -> impl Iterator<Item = u64> {
    let start = row_start(pos);
    (0..ROW).map(move |c| start + c)
}

/// The 16 positions of the column of `pos` within its span, its parity last.
pub fn column_of(pos: u64) -> impl Iterator<Item = u64> {
    let start = span_start(pos) + column(pos);
    (0..1u64 << SPAN_ROWS_LOG2).map(move |r| start + (r << ROW_LOG2))
}

/// `acc ^= b`, the whole block.
pub fn xor_into(acc: &mut Block, b: &Block) {
    for (a, b) in acc.iter_mut().zip(b.iter()) {
        *a ^= *b;
    }
}

/// The XOR of `blocks`: the parity of a row or a column from its content.
pub fn parity_of<'a>(blocks: impl IntoIterator<Item = &'a Block>) -> Block {
    let mut p = ZERO_BLOCK;
    for b in blocks {
        xor_into(&mut p, b);
    }
    p
}

/// A parity block brought along with one of its positions being rewritten: `parity ^= old ^ new`.
pub fn carry(parity: &mut Block, old: &Block, new: &Block) {
    xor_into(parity, old);
    xor_into(parity, new);
}

/// The block at `pos` made again as the XOR of the other 15 of `line` (its row or its column), each read by `read`, with `stand_in` taken for one of them where given.
fn from_line<R: FnMut(u64, &mut Block) -> Result<()>>(pos: u64, line: impl Iterator<Item = u64>, stand_in: Option<(u64, &Block)>, read: &mut R) -> Result<Block> {
    let mut made = ZERO_BLOCK;
    let mut buf = ZERO_BLOCK;
    for p in line {
        if p == pos {
            continue;
        }
        match stand_in {
            Some((at, b)) if at == p => xor_into(&mut made, b),
            _ => {
                read(p, &mut buf)?;
                xor_into(&mut made, &buf);
            }
        }
    }
    Ok(made)
}

/// How [`mend`] made a block again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mended {
    /// From the other 15 of its row.
    Row,
    /// From the other 15 of its column.
    Column,
    /// From its row, with the block at this position of the row made again from that block's column first.
    RowThenColumn(u64),
    /// From its column, with the block at this position of the column made again from that block's row first.
    ColumnThenRow(u64),
}

/// The block at `pos` made again from its span's parity, for a reader whose copy failed its hash.
/// `read` reads a position of the media; `holds` is the reader's check that a candidate is the block it wants (its hash against the one the block's parent names).
/// Tried in order of cost: the row (15 reads), the column (15 more), then each other block of the row made again from its own column and the row tried with it, then the same with row and column exchanged.
/// A candidate is taken only when `holds` says so, so parity that is behind its row (a write cut short between a block and its parity) makes a candidate that is refused and never a wrong block.
/// An error of `read` ends the try it is part of and the next is made: a position that cannot be read is one more lost block.
/// `Err(Corrupt)` when no try holds: the span has lost more than its parity carries.
pub fn mend<R: FnMut(u64, &mut Block) -> Result<()>, H: Fn(&Block) -> bool>(pos: u64, mut read: R, holds: H) -> Result<(Block, Mended)> {
    if let Ok(b) = from_line(pos, row_of(pos), None, &mut read) {
        if holds(&b) {
            return Ok((b, Mended::Row));
        }
    }
    if let Ok(b) = from_line(pos, column_of(pos), None, &mut read) {
        if holds(&b) {
            return Ok((b, Mended::Column));
        }
    }
    for other in row_of(pos).filter(|&p| p != pos) {
        let Ok(stand_in) = from_line(other, column_of(other), None, &mut read) else { continue };
        if let Ok(b) = from_line(pos, row_of(pos), Some((other, &stand_in)), &mut read) {
            if holds(&b) {
                return Ok((b, Mended::RowThenColumn(other)));
            }
        }
    }
    for other in column_of(pos).filter(|&p| p != pos) {
        let Ok(stand_in) = from_line(other, row_of(other), None, &mut read) else { continue };
        if let Ok(b) = from_line(pos, column_of(pos), Some((other, &stand_in)), &mut read) {
            if holds(&b) {
                return Ok((b, Mended::ColumnThenRow(other)));
            }
        }
    }
    Err(Error::Corrupt(alloc::format!("the block at position {pos} failed its hash and its span's parity does not make it again")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// A span of content with its parities written, every content block different.
    fn span(seed: u64) -> Vec<Block> {
        let mut s = alloc::vec![ZERO_BLOCK; SPAN as usize];
        for pos in (0..SPAN).filter(|&p| !is_parity(p)) {
            let mut h = blake3::Hasher::new();
            h.update(&seed.to_le_bytes());
            h.update(&pos.to_le_bytes());
            h.finalize_xof().fill(&mut s[pos as usize]);
        }
        for r in 0..(1u64 << SPAN_ROWS_LOG2) - 1 {
            let start = r << ROW_LOG2;
            s[row_parity(start) as usize] = parity_of(s[start as usize..(start + ROW - 1) as usize].iter());
        }
        for c in 0..ROW {
            let col: Vec<Block> = column_of(c).filter(|&p| p != column_parity(c)).map(|p| s[p as usize]).collect();
            s[column_parity(c) as usize] = parity_of(col.iter());
        }
        s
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
        assert_eq!((ROW, SPAN, SPAN_CONTENT), (16, 256, 225));
        assert_eq!((0..SPAN).filter(|&p| !is_parity(p)).count() as u64, SPAN_CONTENT);
        let pos = 3 * SPAN + (5 << ROW_LOG2) + 7;
        assert_eq!((row(pos), column(pos), span_start(pos), row_start(pos)), (5, 7, 3 * SPAN, 3 * SPAN + 80));
        assert_eq!(row_parity(pos), 3 * SPAN + 80 + 15);
        assert_eq!(column_parity(pos), 3 * SPAN + 240 + 7);
        assert_eq!(row_of(pos).last(), Some(row_parity(pos)));
        assert_eq!(column_of(pos).last(), Some(column_parity(pos)));
        assert!(row_of(pos).any(|p| p == pos) && column_of(pos).any(|p| p == pos));
    }

    /// The span's last position is the parity of its parity row and of its parity column alike, so every row and every column of the grid XORs to zero.
    #[test]
    fn every_line_of_a_written_span_xors_to_zero() {
        let s = span(0);
        for r in 0..1u64 << SPAN_ROWS_LOG2 {
            assert_eq!(parity_of(row_of(r << ROW_LOG2).map(|p| &s[p as usize])), ZERO_BLOCK, "row {r}");
        }
        for c in 0..ROW {
            assert_eq!(parity_of(column_of(c).map(|p| &s[p as usize])), ZERO_BLOCK, "column {c}");
        }
    }

    #[test]
    fn one_lost_block_comes_back_from_its_row() {
        let good = span(1);
        for pos in 0..SPAN {
            let mut media = good.clone();
            media[pos as usize] = [0xA5; crate::BLOCK];
            let (b, how) = mend_in(&media, pos, &good[pos as usize]).unwrap();
            assert!(b == good[pos as usize] && how == Mended::Row, "position {pos}");
        }
    }

    #[test]
    fn two_lost_in_a_row_come_back_from_their_columns() {
        let good = span(2);
        let (x, y) = ((4 << ROW_LOG2) + 2, (4 << ROW_LOG2) + 9);
        let mut media = good.clone();
        (media[x as usize], media[y as usize]) = (ZERO_BLOCK, ZERO_BLOCK);
        assert_eq!(mend_in(&media, x, &good[x as usize]).unwrap().1, Mended::Column);
        assert_eq!(mend_in(&media, y, &good[y as usize]).unwrap().1, Mended::Column);
    }

    /// A whole row lost (16 positions in a run, the longest burst a span always carries): every block of it comes back from its column.
    #[test]
    fn a_whole_row_lost_comes_back() {
        let good = span(3);
        let mut media = good.clone();
        for p in row_of(7 << ROW_LOG2) {
            media[p as usize] = ZERO_BLOCK;
        }
        for p in row_of(7 << ROW_LOG2) {
            let (b, how) = mend_in(&media, p, &good[p as usize]).unwrap();
            assert!(b == good[p as usize] && how == Mended::Column, "position {p}");
        }
    }

    /// Three lost in an L: the corner block has a second loss in its row and in its column, and comes back once one of the two others is made again first.
    #[test]
    fn an_l_of_three_comes_back_by_making_another_first() {
        let good = span(4);
        let (corner, in_row, in_col) = ((2 << ROW_LOG2) + 3, (2 << ROW_LOG2) + 11, (9 << ROW_LOG2) + 3);
        let mut media = good.clone();
        for p in [corner, in_row, in_col] {
            media[p as usize] = ZERO_BLOCK;
        }
        let (b, how) = mend_in(&media, corner, &good[corner as usize]).unwrap();
        assert_eq!(b, good[corner as usize]);
        assert_eq!(how, Mended::RowThenColumn(in_row));
    }

    /// Four lost at the corners of a rectangle is the least loss the geometry does not carry: it is refused, and no wrong block is given.
    #[test]
    fn four_at_a_rectangles_corners_are_refused() {
        let good = span(5);
        let lost = [(1 << ROW_LOG2) + 2, (1 << ROW_LOG2) + 6, (8 << ROW_LOG2) + 2, (8 << ROW_LOG2) + 6];
        let mut media = good.clone();
        for p in lost {
            media[p as usize] = ZERO_BLOCK;
        }
        for p in lost {
            assert!(matches!(mend_in(&media, p, &good[p as usize]), Err(Error::Corrupt(_))), "position {p}");
        }
    }

    /// Parity behind its row (a write cut short after the block and before its parity) makes a candidate the reader refuses; the column still makes the block.
    #[test]
    fn stale_row_parity_gives_no_wrong_block() {
        let good = span(6);
        let pos = (3 << ROW_LOG2) + 5;
        let mut media = good.clone();
        media[row_parity(pos) as usize] = good[row_parity(pos + ROW) as usize];
        media[pos as usize] = ZERO_BLOCK;
        let (b, how) = mend_in(&media, pos, &good[pos as usize]).unwrap();
        assert!(b == good[pos as usize] && how == Mended::Column);
    }

    /// A position that cannot be read is one more lost block: the try it is part of ends and the next is made.
    #[test]
    fn an_unreadable_position_is_a_lost_block() {
        let good = span(7);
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

    #[test]
    fn carry_keeps_a_parity_with_a_rewritten_block() {
        let mut s = span(8);
        let pos = (10 << ROW_LOG2) + 12;
        let new = [0x3C; crate::BLOCK];
        let old = s[pos as usize];
        let (rp, cp, corner) = (row_parity(pos), column_parity(pos), SPAN - 1);
        let (mut r, mut c, mut k) = (s[rp as usize], s[cp as usize], s[corner as usize]);
        carry(&mut r, &old, &new);
        carry(&mut c, &old, &new);
        // The corner is the parity of the parity row: the row parity and the column parity each changed by old ^ new, so it changes by the same.
        carry(&mut k, &old, &new);
        (s[pos as usize], s[rp as usize], s[cp as usize], s[corner as usize]) = (new, r, c, k);
        for line_start in 0..16u64 {
            assert_eq!(parity_of(row_of(line_start << ROW_LOG2).map(|p| &s[p as usize])), ZERO_BLOCK);
            assert_eq!(parity_of(column_of(line_start).map(|p| &s[p as usize])), ZERO_BLOCK);
        }
    }
}
