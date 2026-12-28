//! The unit of work a conversation keeps: what it got and put under
//! syncpoint, until it commits or backs out.

use super::Session;
use crate::descriptor::fixed;

impl Session {
    /// What was got gone, and what was put on its queue.
    pub(super) fn commit(&mut self) {
        self.unit.clear();
        for put in std::mem::take(&mut self.uncommitted) {
            self.arrived(put);
        }
    }

    /// A message put, at the back of its queue.
    pub(super) fn arrived(&mut self, (queue, bytes): (String, Vec<u8>)) {
        if let Some(held) = self.manager.queues.get_mut(&queue) {
            held.push_back(bytes);
        }
    }

    /// Every message of the open unit of work back at the front of its
    /// queue, in the order it was got, and none it put on any.
    pub(super) fn back_out(&mut self) {
        self.uncommitted.clear();
        for (queue, bytes) in self.unit.drain(..).rev() {
            if let Some(held) = self.manager.queues.get_mut(&queue) {
                held.push_front(bytes);
            }
        }
    }
}

impl Session {
    /// `AMQ `, the queue manager's name, and a number no message here
    /// shares.
    pub(super) fn message_id(&mut self) -> [u8; 24] {
        let mut id = [0u8; 24];
        id[0..4].copy_from_slice(b"AMQ ");
        for (slot, byte) in id[4..12].iter_mut().zip(fixed(&self.manager.name, 8)) {
            *slot = byte;
        }
        id[20..24].copy_from_slice(&self.next_id.to_be_bytes());
        self.next_id = self.next_id.wrapping_add(1);
        id
    }
}
