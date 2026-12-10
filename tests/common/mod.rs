//! A block device in memory whose power can be cut: the crash tests' device.
//! Two devices of a mirror share one [`Power`], so a cut stops both at the same write, as a device's supply would.
#![allow(dead_code)]

use manifestus::{Block, BlockDev, Error, Result, ZERO_BLOCK};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

/// The supply two devices share: block writes left before the cut (an erased block counts as a write), and what the write in flight at the cut leaves behind.
pub struct Power {
    left: AtomicI64,
    /// Whether the block being written at the cut is left half written (noise to its reader) or as it was.
    tear: AtomicBool,
    cut: AtomicBool,
}

impl Power {
    /// Power that stays on.
    pub fn on() -> Arc<Power> {
        Arc::new(Power { left: AtomicI64::new(i64::MAX), tear: AtomicBool::new(false), cut: AtomicBool::new(false) })
    }

    /// Cut the power at the write after `writes` more: that write is torn (`tear`) or dropped, and every later one fails.
    pub fn cut_after(&self, writes: i64, tear: bool) {
        self.tear.store(tear, Ordering::SeqCst);
        self.left.store(writes, Ordering::SeqCst);
    }

    pub fn is_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }

    /// Block writes made since the last `cut_after(budget, ..)` while the power stayed on.
    pub fn used(&self, budget: i64) -> i64 {
        budget - self.left.load(Ordering::SeqCst)
    }
}

/// What a write meets: the power on, the cut arriving at this very write, or the power already gone.
enum Supply {
    On,
    CutNow { tear: bool },
    Gone,
}

fn dead() -> Error {
    Error::Corrupt("power cut".into())
}

#[derive(Clone)]
pub struct MemDev {
    blocks: Arc<Mutex<Vec<Block>>>,
    power: Arc<Power>,
    /// The most blocks the device can hold (`BlockDev::max_blocks`): u64::MAX for one that grows as a host file does.
    max: u64,
    /// Raw NAND's rule: a page that holds anything cannot be written again until it is erased (written with zeros, the default `BlockDev::erase`). A write that breaks it fails.
    nand: bool,
}

impl MemDev {
    pub fn new(blocks: u64, power: &Arc<Power>) -> MemDev {
        MemDev { blocks: Arc::new(Mutex::new(vec![ZERO_BLOCK; blocks as usize])), power: power.clone(), max: u64::MAX, nand: false }
    }

    /// A device that refuses to program a page twice, as raw NAND does.
    pub fn nand(blocks: u64, power: &Arc<Power>) -> MemDev {
        MemDev { nand: true, ..MemDev::new(blocks, power) }
    }

    /// A device of a fixed size, as a partition is.
    pub fn fixed(blocks: u64, power: &Arc<Power>) -> MemDev {
        MemDev { max: blocks, ..MemDev::new(blocks, power) }
    }

    /// The device as the next boot finds it: the same blocks, on power that is on.
    pub fn rebooted(&self) -> MemDev {
        MemDev { blocks: Arc::new(Mutex::new(self.blocks.lock().unwrap().clone())), power: Power::on(), max: self.max, nand: self.nand }
    }

    /// A copy of the device as it stands, on another supply: the same start for many runs.
    pub fn forked(&self, power: &Arc<Power>) -> MemDev {
        MemDev { blocks: Arc::new(Mutex::new(self.blocks.lock().unwrap().clone())), power: power.clone(), max: self.max, nand: self.nand }
    }

    /// A block as it lies on the device, whatever the power.
    pub fn peek(&self, lba: u64) -> Block {
        self.blocks.lock().unwrap()[lba as usize]
    }

    /// A block put on the device behind the engine's back, whatever the power.
    pub fn poke(&self, lba: u64, b: &Block) {
        self.blocks.lock().unwrap()[lba as usize] = *b;
    }

    fn supply(&self) -> Supply {
        if self.power.cut.load(Ordering::SeqCst) {
            return Supply::Gone;
        }
        if self.power.left.fetch_sub(1, Ordering::SeqCst) <= 0 {
            self.power.cut.store(true, Ordering::SeqCst);
            return Supply::CutNow { tear: self.power.tear.load(Ordering::SeqCst) };
        }
        Supply::On
    }
}

impl BlockDev for MemDev {
    fn block_count(&self) -> u64 {
        self.blocks.lock().unwrap().len() as u64
    }

    fn max_blocks(&self) -> u64 {
        self.max
    }

    fn read(&mut self, lba: u64, buf: &mut Block) -> Result<()> {
        if self.power.is_cut() {
            return Err(dead());
        }
        let blocks = self.blocks.lock().unwrap();
        *buf = *blocks.get(lba as usize).ok_or(Error::Bounds(lba))?;
        Ok(())
    }

    fn write(&mut self, lba: u64, buf: &Block) -> Result<()> {
        let supply = self.supply();
        let mut blocks = self.blocks.lock().unwrap();
        let at = blocks.get_mut(lba as usize).ok_or(Error::Bounds(lba))?;
        if self.nand && *at != ZERO_BLOCK && *buf != ZERO_BLOCK {
            return Err(Error::Corrupt(format!("page {lba} programmed twice without an erase")));
        }
        match supply {
            Supply::On => {
                *at = *buf;
                Ok(())
            }
            Supply::CutNow { tear } => {
                if tear {
                    // Half the new block over the old one, and a run of ones where the write stopped: sealed by nothing.
                    at[..1 << 11].copy_from_slice(&buf[..1 << 11]);
                    at[1 << 11..(1 << 11) + (1 << 6)].fill(0xFF);
                }
                Err(dead())
            }
            Supply::Gone => Err(dead()),
        }
    }

    fn flush(&mut self) -> Result<()> {
        if self.power.is_cut() {
            return Err(dead());
        }
        Ok(())
    }

    fn grow(&mut self, new_blocks: u64) -> Result<()> {
        if self.power.is_cut() {
            return Err(dead());
        }
        if new_blocks > self.max {
            return Err(Error::Corrupt("device of a fixed size".into()));
        }
        let mut blocks = self.blocks.lock().unwrap();
        if (new_blocks as usize) > blocks.len() {
            blocks.resize(new_blocks as usize, ZERO_BLOCK);
        }
        Ok(())
    }
}
