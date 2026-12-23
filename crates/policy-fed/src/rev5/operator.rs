//! The node's side of the escape-operator exchange (`WIR-41`).

use super::OperatorLink;
use crate::object_only;
use hmac::{Hmac, Mac};
use policy_btc::rev5::hex_bytes;
use policy_crypto::rev5::random;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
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

/// One parent on one connection. The answer is empty until the escape operator has proved itself.
#[derive(Serialize)]
pub struct Session<'a> {
    #[serde(skip)]
    link: &'a OperatorLink,
    wallet_id: &'a str,
    recipient: u32,
    txid: &'a str,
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

object_only!(Opened, Received);

impl<'a> Session<'a> {
    pub fn new(link: &'a OperatorLink, wallet_id: &'a str, txid: &'a str) -> Result<Self, String> {
        Ok(Self {
            link,
            wallet_id,
            recipient: link.recipient,
            txid,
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
                proof: hex::encode(self.mac("node").finalize().into_bytes()),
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
}
