//! The escape-operator exchange (`WIR-41`): the node's side of it, and the escape wallet's.

use super::OperatorLink;
use crate::object_only;
use hmac::{Hmac, Mac};
use policy_btc::rev5::hex_bytes;
use policy_crypto::rev5::random;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::borrow::Cow;
use zeroize::Zeroizing;

/// The finalized Escape an export carries.
pub struct Parent {
    pub vsize: u64,
    pub fee: u64,
    /// Index and amount of each output the escape operator may spend.
    pub outputs: Vec<(usize, u64)>,
    pub hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Delivered,
    Refused,
    Unknown,
}

/// One parent on one connection. On the node's side the answer is empty until the escape operator has proved
/// itself.
#[derive(Serialize)]
pub struct Session<'a> {
    #[serde(skip)]
    link: &'a OperatorLink,
    wallet_id: &'a str,
    recipient: u32,
    txid: Cow<'a, str>,
    challenge: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    answer: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Opened {
    answer: String,
    proof: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Received {
    receipt: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Asked {
    wallet_id: String,
    recipient: u32,
    txid: String,
    challenge: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Exported {
    wallet_id: String,
    recipient: u32,
    txid: String,
    challenge: String,
    answer: String,
    proof: String,
    vsize: u64,
    fee: u64,
    outputs: Vec<(usize, u64)>,
    hex: String,
}

object_only!(Opened, Received, Asked, Exported);

impl<'a> Session<'a> {
    pub fn new(link: &'a OperatorLink, wallet_id: &'a str, txid: &'a str) -> Result<Self, String> {
        Ok(Self {
            link,
            wallet_id,
            recipient: link.recipient,
            txid: txid.into(),
            challenge: hex::encode(random::<32>()?),
            answer: String::new(),
        })
    }

    fn mac(&self, role: &str) -> Hmac<Sha512> {
        let mut mac = Hmac::new_from_slice(self.link.credential.as_slice())
            .expect("HMAC takes a key of any length");
        let Self {
            wallet_id,
            recipient,
            txid,
            challenge,
            answer,
            ..
        } = self;
        mac.update(
            format!("btc-policy-node escape operator v1\n{role}\n{wallet_id}\n{recipient}\n{txid}\n{challenge}\n{answer}")
                .as_bytes(),
        );
        mac
    }

    fn proven(&self, role: &str, proof: &str) -> bool {
        hex_bytes::<64>(proof).is_ok_and(|proof| self.mac(role).verify_slice(&proof).is_ok())
    }

    pub fn request(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("session request")
    }

    /// Accept the escape operator's answer only with its proof over this connection's values.
    pub fn open(&mut self, status: u16, reply: &[u8]) -> bool {
        let Some(opened) = serde_json::from_slice::<Opened>(reply)
            .ok()
            .filter(|opened| status == 200 && hex_bytes::<32>(&opened.answer).is_ok())
        else {
            return false;
        };
        self.answer = opened.answer;
        self.proven("listener", &opened.proof)
    }

    pub fn export(&self, parent: &Parent) -> Zeroizing<Vec<u8>> {
        #[derive(Serialize)]
        struct Export<'a> {
            #[serde(flatten)]
            session: &'a Session<'a>,
            proof: String,
            vsize: u64,
            fee: u64,
            outputs: &'a [(usize, u64)],
            hex: &'a str,
        }
        Zeroizing::new(
            serde_json::to_vec(&Export {
                session: self,
                proof: self.proof("node"),
                vsize: parent.vsize,
                fee: parent.fee,
                outputs: &parent.outputs,
                hex: &parent.hex,
            })
            .expect("export request"),
        )
    }

    pub fn delivery(&self, reply: Option<(u16, Vec<u8>)>) -> Delivery {
        match reply {
            Some((200, body)) => match serde_json::from_slice::<Received>(&body) {
                Ok(received) if self.proven("receipt", &received.receipt) => Delivery::Delivered,
                _ => Delivery::Unknown,
            },
            Some(_) => Delivery::Refused,
            None => Delivery::Unknown,
        }
    }
}

/// The escape wallet's side.
impl<'a> Session<'a> {
    /// The session that a node asks for, under a fresh answer. Nothing if it is for another vault or recipient,
    /// or is not in the pinned form.
    pub fn accept(
        link: &'a OperatorLink,
        wallet_id: &'a str,
        body: &[u8],
    ) -> Result<Option<Self>, String> {
        let asked = serde_json::from_slice::<Asked>(body).ok().filter(|asked| {
            asked.wallet_id == wallet_id
                && asked.recipient == link.recipient
                && hex_bytes::<32>(&asked.txid).is_ok()
                && hex_bytes::<32>(&asked.challenge).is_ok()
        });
        let Some(Asked {
            txid, challenge, ..
        }) = asked
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            link,
            wallet_id,
            recipient: link.recipient,
            txid: txid.into(),
            challenge,
            answer: hex::encode(random::<32>()?),
        }))
    }

    fn proof(&self, role: &str) -> String {
        hex::encode(self.mac(role).finalize().into_bytes())
    }

    /// The body that proves the escape wallet to the node.
    pub fn answered(&self) -> String {
        let (answer, proof) = (&self.answer, self.proof("listener"));
        format!(r#"{{"answer":"{answer}","proof":"{proof}"}}"#)
    }

    /// The txid and the parent of an export that a node proved over this session's values, and the body that
    /// tells it of the delivery. The session ends here, so its answer is good for one export at most.
    pub fn received(self, body: &[u8]) -> Option<(String, Parent, String)> {
        let export: Exported = serde_json::from_slice(body).ok()?;
        let same = export.wallet_id == self.wallet_id
            && export.recipient == self.recipient
            && export.txid == self.txid
            && export.challenge == self.challenge
            && export.answer == self.answer;
        if !same || !self.proven("node", &export.proof) {
            return None;
        }
        let receipt = format!(r#"{{"receipt":"{}"}}"#, self.proof("receipt"));
        let parent = Parent {
            vsize: export.vsize,
            fee: export.fee,
            outputs: export.outputs,
            hex: export.hex,
        };
        Some((export.txid, parent, receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proofs_match_the_protocol_vector() {
        let link = OperatorLink {
            recipient: 7,
            endpoint: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 9900)).to_string(),
            credential: Zeroizing::new([0x55; 32]),
            tls_key: None,
        };
        let (wallet, txid) = ("22".repeat(32), "a1".repeat(16) + &"b2".repeat(16));
        let mut session = Session::new(&link, &wallet, &txid).unwrap();
        session.challenge = "66".repeat(32);
        let listener = "3041c097ac5aa555be2e7f5106541a1ad26f1e8466cc2297318f27542e987a51a7de206628e22b3be629e5cb806374ff94b8b7a48bd0f94f91afe84cada61fc1";
        let node = "86e52dc7e5fe2b1e6a412e1543b1b2bc5efa1482530ae35779f95a420dfc5f0e0fc1035949d5a0767b24d6ab50e9276bf8e93885ac3d26d6f9d844a41e9ea2bc";
        let answer = |proof: &str| {
            format!(r#"{{"answer":"{}","proof":"{proof}"}}"#, "77".repeat(32)).into_bytes()
        };
        assert!(!session.open(200, &answer(node)));
        assert!(!session.open(401, &answer(listener)));
        assert!(session.open(200, &answer(listener)));

        let parent = Parent {
            vsize: 200,
            fee: 100,
            outputs: vec![(1, 5_000)],
            hex: "00".into(),
        };
        let body: serde_json::Value = serde_json::from_slice(&session.export(&parent)).unwrap();
        assert_eq!(body["proof"], node);
        assert_eq!(body["outputs"], serde_json::json!([[1, 5_000]]));
        assert_eq!(body.as_object().unwrap().len(), 10);

        let receipt = |proof: &str| Some((200, format!(r#"{{"receipt":"{proof}"}}"#).into_bytes()));
        let good =
            "ee514e05185f6ce5de09155a801b0ee8a9de20a830a45156a57f30fc1411df0cdbc64963b2dd7d2cec86f9178cbca4df3f66460fef37c52cf42a9e0d6ccf5480";
        assert_eq!(session.delivery(receipt(good)), Delivery::Delivered);
        assert_eq!(session.delivery(receipt(node)), Delivery::Unknown);
        assert_eq!(session.delivery(Some((403, vec![]))), Delivery::Refused);
        assert_eq!(session.delivery(None), Delivery::Unknown);
    }

    #[test]
    fn the_escape_wallet_takes_one_proved_export_of_its_own_session() {
        let link = |credential| OperatorLink {
            recipient: 7,
            endpoint: String::new(),
            credential: Zeroizing::new([credential; 32]),
            tls_key: None,
        };
        let (link, stranger) = (link(1), link(2));
        let (wallet, txid) = ("22".repeat(32), "a1".repeat(32));
        let accept = |body: &[u8]| Session::accept(&link, &wallet, body).unwrap();
        let open = |link| {
            let mut node = Session::new(link, &wallet, &txid).unwrap();
            let held = accept(&node.request()).unwrap();
            let opened = node.open(200, held.answered().as_bytes());
            (node, held, opened)
        };
        let parent = Parent {
            vsize: 200,
            fee: 100,
            outputs: vec![(1, 5_000)],
            hex: "00".into(),
        };
        let (node, held, opened) = open(&link);
        assert!(opened);
        let export = node.export(&parent);
        let (named, taken, receipt) = held.received(&export).unwrap();
        assert_eq!((named, taken.outputs, taken.fee), (txid.clone(), vec![(1, 5_000)], 100));
        assert_eq!(node.delivery(Some((200, receipt.into()))), Delivery::Delivered);

        // The same export on another connection, and one from a node with another credential.
        assert!(open(&link).1.received(&export).is_none());
        let (node, held, opened) = open(&stranger);
        assert!(!opened && held.received(&node.export(&parent)).is_none());
        // A value that the proof covers and that differs from the session.
        let (node, held, _) = open(&link);
        let text = String::from_utf8(node.export(&parent).to_vec()).unwrap();
        assert!(held.received(text.replace(&txid, &"a2".repeat(32)).as_bytes()).is_none());

        let node = Session::new(&link, &wallet, &txid).unwrap();
        let good = String::from_utf8(node.request()).unwrap();
        assert!(accept(good.as_bytes()).is_some());
        for (from, to) in [
            (wallet.as_str(), "23".repeat(32)),
            ("\"recipient\":7", "\"recipient\":8".into()),
            (&txid, "A1".repeat(32)),
            (&node.challenge, "66".into()),
            ("{", "{\"more\":1,".into()),
        ] {
            assert!(accept(good.replacen(from, &to, 1).as_bytes()).is_none(), "{to}");
        }
    }
}
