use super::*;
use crate::poll::Kind;
use crate::status::tests::id;
use std::collections::BTreeMap;

/// The queue of a guardian that lists these spends, the oldest first, and has dropped the rest of its cursor.
fn queue(cursor: u64, spends: impl IntoIterator<Item = usize>) -> Queue {
    let spends: Vec<_> = spends.into_iter().map(|number| Spend {
        kind: Kind::Unrecognized,
        txid: id(number),
        outpoint: format!("{}:0", id(number)),
    }).collect();
    Queue {
        cursor,
        held: spends.len() as u64,
        spends,
        rejects: BTreeMap::new(),
    }
}

/// `OPR-87`: every spend of the last answer is kept, whatever its place, and the 1 024 others that were
/// consumed last.
#[test]
fn a_spend_is_told_once_while_the_queue_can_hold_it() {
    let mut kept = Kept::default();
    let mut told = |cursor, spends: Vec<usize>| {
        let queue = queue(cursor, spends);
        let fresh = kept.consume(&queue);
        (fresh.spends.iter().map(|(spend, _)| usize::from_str_radix(&spend.txid, 16).unwrap()).collect::<Vec<_>>(), fresh.gap)
    };
    assert_eq!(told(3, vec![1, 2, 2]), (vec![1, 2], None));
    assert_eq!(told(4, vec![3, 2, 1]), (vec![3], None));
    // The first spend stays listed while 1 024 others come and go. All that the queue dropped was read.
    let many: Vec<usize> = (10..10 + QUEUE).collect();
    assert_eq!(told(1028, many.clone()), (many.clone(), None));
    assert_eq!(told(1030, vec![1]), (vec![], Some("alerts dropped")));
    assert_eq!(told(1031, vec![1]), (vec![], None));
    // 1 is listed. Of the others the 1 024 of the full queue were the last, and 2 and 3 went before them.
    let again = told(2100, many.iter().copied().skip(1).chain([1, 2, 3]).collect());
    assert_eq!(again, (vec![2, 3], Some("alerts dropped")));
    assert_eq!(told(2099, vec![]).1, Some("cursor went back"));
}
