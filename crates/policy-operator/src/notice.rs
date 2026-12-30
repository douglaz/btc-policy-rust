//! What the display of a Spend cannot show (`OPR-85`). The help text and the operator guide carry the
//! whole list, and each Spend the items that apply to it.

use policy_btc::compose::{Facts, Form};

const COUNTED: &str =
    "Mature confirmed coins left out and verified immature coinbases still count in the floor.";
const LATER: &str = "Coins left out can later be spent by a Spend, moved by an eligible refresh, or \
spent through Recovery after their timelock.";
const OTHERS: &str = "payment never appeared, another input spent, or the change already spent";

const ITEMS: [&str; 19] = [
    "Each coin is read individually at the same tip; the reads do not prove the coins were live together.",
    "One pending parent only; a second pending parent and change of unconfirmed change are refused.",
    "While a parent is pending, its change is required in the payment and the paired Escape, even when \
     the confirmed coins alone would suffice. If the parent confirms, the signed pair stays valid. If it \
     is replaced, evicted or conflicted, neither can confirm unless that exact change output becomes \
     available again.",
    "A bounded search can miss a covering set that exists. \"This search found no covering set\", \"no \
     covering set exists\", an exhausted budget and \"the payment cannot be funded\" are different \
     outcomes.",
    "Mature confirmed coins left out and verified immature coinbases still count in the floor. The \
     change counts once for the roots its parent spent. Coins left out can later be spent by a Spend, \
     moved by an eligible refresh, or spent through Recovery after their timelock.",
    "While the parent is unconfirmed, a node can assemble the payment only if it accepted the parent \
     itself.",
    "A deposit that confirms after signing can raise a node's floor and leave the Escape unreleasable.",
    "If the change stays unavailable through the sweep window, the Escape misses it. Armed nodes still \
     enter Lockdown, the payment can keep its slot and Hot booking, released shares stay usable if the \
     exact input returns, and the wallet cannot broadcast the parent.",
    "The watch reads only the payment's change. A null is inconclusive (parent gone, payment never \
     appeared, another input spent, or the change already spent) and never permits reissue.",
    "The payment carries one Escape at one signed fee, standalone or CPFP, and nothing raises that fee \
     later. A CPFP Escape needs the escape wallet to build and submit its child before it can confirm.",
    "A node can release an ordinary Hot share and still be unable to assemble. A full quorum can complete \
     the exact signed transaction, and an exposed Hot booking is not refunded at collection.",
    "A node's retained accounting can already set a higher floor than the wallet's at signing, with no \
     later deposit, so a passing preview does not guarantee an emergency exit.",
    "Unconfirmed deposits are outside the wallet's inventory and are never spent or counted until they \
     confirm.",
    "Refusals name no coin. Reconcile independently; an input record from an earlier Spend can help, and \
     a refused attempt writes none.",
    "A Spend is refused with the budget reason whenever more than 1 024 confirmed coins are at the vault \
     address, whatever the amount. Anyone who knows the vault address can cause this, for example with \
     1 025 deposits of 546 sat (559 650 sat).",
    "The pending parent is proved vault-authorized by user and quorum signatures, not proved to be one \
     this coordinator requested.",
    "After the parent confirms, a node may still count the parent's own Escape and withhold its share for \
     a new Escape that leaves the former change out. A node stops counting that Escape only after the \
     parent has at least ten confirmations at the node's own tip, and never if the node released a share \
     of it; the wallet cannot see either condition, so no wait makes a new Escape certain to be released.",
    "Nothing this program sends can replace a resident Hot payment or raise its fee.",
    "While a payment over pending change is resident, the next Spend is refused; this lasts until the \
     first parent confirms, or the first parent or that payment leaves the mempool, with no protocol time \
     bound. During the Hold the payment is not resident and this does not apply.",
];

/// The whole list under its own numbers.
pub(crate) fn help() -> String {
    let lines = ITEMS.iter().enumerate();
    lines.map(|(index, text)| format!("{:>3}. {text}\n", index + 1)).collect()
}

/// The notice of one Spend. Its conditions come from the accepted view and the selection alone.
pub(crate) fn notice(facts: &Facts) -> String {
    let uncounted = facts.left.0 + facts.immature.0 > 0;
    let mut text = "what this display does not show:\n".to_owned();
    for (index, item) in ITEMS.iter().enumerate() {
        let line = match index + 1 {
            1 if facts.reads >= 2 => (*item).to_owned(),
            2 | 3 | 6 | 8 | 16 | 19 if facts.pending => (*item).to_owned(),
            5 if uncounted || facts.pending => {
                let mut parts = Vec::new();
                if uncounted {
                    let ((left, sum), (young, held)) = (facts.left, facts.immature);
                    let counts = format!(
                        "Left out: {left} mature coin(s), {sum} sat. Immature: {young} coin(s), {held} sat."
                    );
                    parts.extend([COUNTED.to_owned(), counts, LATER.to_owned()]);
                }
                if facts.pending {
                    let once = "This wallet's floor counts the change once for the roots its parent spent.";
                    parts.push(once.into());
                }
                parts.join(" ")
            }
            9 if !facts.pending => format!(
                "The watch reads only the payment's change. A null is inconclusive ({OTHERS}) and never \
                 permits reissue."
            ),
            10 => match facts.form {
                Form::Standalone => {
                    format!("{item} This Escape is standalone and pays {} sat.", facts.escape_fee)
                }
                Form::Cpfp => format!(
                    "{item} This Escape is CPFP and pays {} sat. Its child needs a fee of about {} sat.",
                    facts.escape_fee, facts.child_fee
                ),
            },
            17 if facts.former => (*item).to_owned(),
            4 | 7 | 9 | 11 | 12 | 13 => (*item).to_owned(),
            _ => continue,
        };
        text += &format!("- {line}\n");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Which items a notice has, by the first words that tell them apart.
    fn shown(facts: &Facts) -> Vec<usize> {
        let text = notice(facts);
        let mut found: Vec<usize> = text
            .lines()
            .skip(1)
            .map(|line| {
                let line = line.trim_start_matches("- ");
                let same = |item: &&str| line.get(..30) == item.get(..30);
                match ITEMS.iter().position(|item| same(&item)) {
                    Some(index) => index + 1,
                    None => 5,
                }
            })
            .collect();
        found.sort_unstable();
        found
    }

    #[test]
    fn a_notice_has_the_items_that_apply() {
        let mut facts = Facts {
            reads: 1,
            pending: false,
            left: (0, 0),
            immature: (0, 0),
            form: Form::Standalone,
            escape_fee: 700,
            child_fee: 122,
            former: false,
        };
        assert_eq!(shown(&facts), [4, 7, 9, 10, 11, 12, 13]);
        let text = notice(&facts);
        assert!(text.contains("standalone and pays 700 sat") && !text.contains("parent gone"));

        (facts.reads, facts.left, facts.immature, facts.former) = (4, (2, 50), (1, 9), true);
        assert_eq!(shown(&facts), [1, 4, 5, 7, 9, 10, 11, 12, 13, 17]);
        let text = notice(&facts);
        assert!(text.contains("Left out: 2 mature coin(s), 50 sat. Immature: 1 coin(s), 9 sat."));
        assert!(!text.contains("counts the change once"));

        facts = Facts {
            pending: true,
            left: (0, 0),
            immature: (0, 0),
            former: false,
            form: Form::Cpfp,
            ..facts
        };
        assert_eq!(shown(&facts), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 19]);
        let text = notice(&facts);
        let once = "- This wallet's floor counts the change once for the roots its parent spent.\n";
        assert!(text.contains(once) && text.contains("parent gone"));
        assert!(text.contains("CPFP and pays 700 sat. Its child needs a fee of about 122 sat."));

        // The operator guide has the same list, with its own line breaks.
        let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(help().lines().count(), 19);
        let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/operator-guide.md");
        assert!(words(&std::fs::read_to_string(guide).unwrap()).contains(&words(&help())));
    }
}
